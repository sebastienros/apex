#if NET11_0_OR_GREATER
#pragma warning disable SYSLIB5007

using System.Buffers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Apex.SqlClient.Internal;

internal sealed class LowLevelTlsStream : Stream
{
    private const int CipherBufferSize = 32 * 1024;
    private const int MaximumCipherBufferSize = 1024 * 1024;
    private const int MaximumTlsPlaintextSize = 16 * 1024;

    // How long disposal tries to send close_notify. It needs the application write lock, which a
    // writer blocked because the peer stopped reading holds until its write ends. At the deadline
    // the transport is disposed: that fails the blocked write (and a close_notify that is itself
    // stuck), and disposal goes on without close_notify.
    internal static readonly TimeSpan DefaultShutdownTimeout = TimeSpan.FromSeconds(1);
    private static readonly Action<object?> s_abortTransport =
      static state => ((Stream)state!).Dispose();
    private readonly Stream _inner;
    private readonly SslClientAuthenticationOptions _authenticationOptions;
    private readonly TlsContext _context;
    private readonly TlsBufferSession _session;
    private readonly SemaphoreSlim _readLock = new(1, 1);
    private readonly SemaphoreSlim _applicationWriteLock = new(1, 1);
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly SemaphoreSlim _stateLock = new(1, 1);
    private byte[]? _cipherInput;
    private byte[]? _cipherOutput;
    private byte[]? _plainInput;
    private int _cipherStart;
    private int _cipherEnd;
    private int _plainStart;
    private int _plainEnd;
    private int _disposed;
    private int _activeOperations;
    private int _releaseRequested;
    private int _resourcesReleased;

    private LowLevelTlsStream(
        Stream inner,
        SslClientAuthenticationOptions authenticationOptions)
    {
        _inner = inner;
        _authenticationOptions = authenticationOptions;
        var contextOptions = authenticationOptions;
        if (authenticationOptions.RemoteCertificateValidationCallback is { } validation)
        {
            contextOptions = new SslClientAuthenticationOptions
            {
                AllowRenegotiation = authenticationOptions.AllowRenegotiation,
                AllowTlsResume = authenticationOptions.AllowTlsResume,
                ApplicationProtocols = authenticationOptions.ApplicationProtocols,
                CertificateChainPolicy = authenticationOptions.CertificateChainPolicy,
                CertificateRevocationCheckMode = authenticationOptions.CertificateRevocationCheckMode,
                CipherSuitesPolicy = authenticationOptions.CipherSuitesPolicy,
                ClientCertificates = authenticationOptions.ClientCertificates,
                ClientCertificateContext = authenticationOptions.ClientCertificateContext,
                EnabledSslProtocols = authenticationOptions.EnabledSslProtocols,
                EncryptionPolicy = authenticationOptions.EncryptionPolicy,
                LocalCertificateSelectionCallback = authenticationOptions.LocalCertificateSelectionCallback,
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                  validation(this, certificate, chain, errors),
                TargetHost = authenticationOptions.TargetHost,
            };
        }
        TlsContext? context = null;
        TlsBufferSession? session = null;
        try
        {
            context = TlsContext.CreateClient(contextOptions);
            session = new TlsBufferSession();
            session.SetContext(context);
            _cipherInput = ArrayPool<byte>.Shared.Rent(CipherBufferSize);
            _cipherOutput = ArrayPool<byte>.Shared.Rent(CipherBufferSize);
            _plainInput = ArrayPool<byte>.Shared.Rent(CipherBufferSize);
            _context = context;
            _session = session;
        }
        catch
        {
            session?.Dispose();
            context?.Dispose();
            ReturnBuffer(ref _cipherInput);
            ReturnBuffer(ref _cipherOutput);
            ReturnBuffer(ref _plainInput);
            throw;
        }
    }

    internal SslApplicationProtocol NegotiatedApplicationProtocol =>
      _session.NegotiatedApplicationProtocol;

    internal X509Certificate2? RemoteCertificate => _session.GetRemoteCertificate();

    internal TimeSpan ShutdownTimeout { get; set; } = DefaultShutdownTimeout;

    public override bool CanRead => Volatile.Read(ref _disposed) == 0 && _inner.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => Volatile.Read(ref _disposed) == 0 && _inner.CanWrite;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    internal static async ValueTask<LowLevelTlsStream> AuthenticateAsClientAsync(
        Stream inner,
        SslClientAuthenticationOptions authenticationOptions,
        CancellationToken cancellationToken)
    {
        LowLevelTlsStream stream = new(inner, authenticationOptions);
        try
        {
            await stream.AuthenticateAsync(cancellationToken).ConfigureAwait(false);
            return stream;
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public override void Flush()
    {
        ThrowIfDisposed();
        _inner.Flush();
    }

    public override Task FlushAsync(CancellationToken cancellationToken)
    {
        ThrowIfDisposed();
        return _inner.FlushAsync(cancellationToken);
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        ThrowIfDisposed();
        if (buffer.IsEmpty)
        {
            return 0;
        }

        _readLock.Wait();
        try
        {
            BeginOperation();
            if (TryCopyPlaintext(buffer, out var copied))
            {
                return copied;
            }

            while (true)
            {
                TlsOperationStatus status;
                int written;
                _stateLock.Wait();
                try
                {
                    var usePlainBuffer = buffer.Length < MaximumTlsPlaintextSize;
                    status = ReadSession(
                        usePlainBuffer ? GetPlainInput() : buffer,
                        out written);
                    if (usePlainBuffer && written > 0)
                    {
                        _plainStart = 0;
                        _plainEnd = written;
                    }

                    try
                    {
                        DrainPendingOutput();
                    }
                    catch
                    {
                        if (!usePlainBuffer && written > 0)
                        {
                            SavePlaintext(buffer[..written]);
                        }

                        throw;
                    }
                }
                finally
                {
                    _stateLock.Release();
                }

                if (written > 0)
                {
                    return TryCopyPlaintext(buffer, out copied) ? copied : written;
                }

                switch (status)
                {
                    case TlsOperationStatus.NeedMoreData:
                        ReadCiphertext();
                        break;
                    case TlsOperationStatus.DestinationTooSmall:
                        if (ReadIntoPlaintextBuffer() > 0 &&
                            TryCopyPlaintext(buffer, out copied))
                        {
                            return copied;
                        }
                        break;
                    case TlsOperationStatus.Closed:
                        return 0;
                    case TlsOperationStatus.NeedsCertificateValidation:
                        _stateLock.Wait();
                        try
                        {
                            ResolveCertificateValidation();
                        }
                        finally
                        {
                            _stateLock.Release();
                        }
                        break;
                    case TlsOperationStatus.CertificateRequested:
                        _stateLock.Wait();
                        try
                        {
                            ResolveClientCertificate();
                        }
                        finally
                        {
                            _stateLock.Release();
                        }
                        break;
                    case TlsOperationStatus.Complete:
                        // TLS 1.3 post-handshake records can complete without plaintext.
                        break;
                    default:
                        throw UnexpectedStatus(status, "read");
                }
            }
        }
        finally
        {
            EndOperation(_readLock);
        }
    }

    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        if (buffer.IsEmpty)
        {
            return 0;
        }

        await _readLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            BeginOperation();
            if (TryCopyPlaintext(buffer.Span, out var copied))
            {
                return copied;
            }

            while (true)
            {
                TlsOperationStatus status;
                int written;
                await _stateLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    var usePlainBuffer = buffer.Length < MaximumTlsPlaintextSize;
                    status = ReadSession(
                        usePlainBuffer ? GetPlainInput() : buffer.Span,
                        out written);
                    if (usePlainBuffer && written > 0)
                    {
                        _plainStart = 0;
                        _plainEnd = written;
                    }

                    try
                    {
                        await DrainPendingOutputAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch
                    {
                        if (!usePlainBuffer && written > 0)
                        {
                            SavePlaintext(buffer.Span[..written]);
                        }

                        throw;
                    }
                }
                finally
                {
                    _stateLock.Release();
                }

                if (written > 0)
                {
                    return TryCopyPlaintext(buffer.Span, out copied) ? copied : written;
                }

                switch (status)
                {
                    case TlsOperationStatus.NeedMoreData:
                        await ReadCiphertextAsync(cancellationToken).ConfigureAwait(false);
                        break;
                    case TlsOperationStatus.DestinationTooSmall:
                        if (await ReadIntoPlaintextBufferAsync(cancellationToken).ConfigureAwait(false) > 0 &&
                            TryCopyPlaintext(buffer.Span, out copied))
                        {
                            return copied;
                        }
                        break;
                    case TlsOperationStatus.Closed:
                        return 0;
                    case TlsOperationStatus.NeedsCertificateValidation:
                        await _stateLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                        try
                        {
                            ResolveCertificateValidation();
                        }
                        finally
                        {
                            _stateLock.Release();
                        }
                        break;
                    case TlsOperationStatus.CertificateRequested:
                        await _stateLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                        try
                        {
                            ResolveClientCertificate();
                        }
                        finally
                        {
                            _stateLock.Release();
                        }
                        break;
                    case TlsOperationStatus.Complete:
                        // TLS 1.3 post-handshake records can complete without plaintext.
                        break;
                    default:
                        throw UnexpectedStatus(status, "read");
                }
            }
        }
        finally
        {
            EndOperation(_readLock);
        }
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ArgumentNullException.ThrowIfNull(buffer);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        ThrowIfDisposed();
        if (buffer.IsEmpty)
        {
            return;
        }

        _applicationWriteLock.Wait();
        try
        {
            BeginOperation();
            while (!buffer.IsEmpty)
            {
                _stateLock.Wait();
                try
                {
                    var status = _session.Write(
                        buffer,
                        GetCipherOutput(),
                        out var consumed,
                        out var written);
                    var hadPendingOutput = _session.HasPendingOutput;
                    WriteCiphertext(written);
                    DrainPendingOutput();
                    buffer = buffer[consumed..];
                    HandleWriteStatus(status, consumed, written, hadPendingOutput);
                }
                finally
                {
                    _stateLock.Release();
                }
            }
        }
        finally
        {
            EndOperation(_applicationWriteLock);
        }
    }

    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        if (buffer.IsEmpty)
        {
            return;
        }

        await _applicationWriteLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            BeginOperation();
            var position = 0;
            while (position < buffer.Length)
            {
                await _stateLock.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    var status = _session.Write(
                        buffer.Span[position..],
                        GetCipherOutput(),
                        out var consumed,
                        out var written);
                    var hadPendingOutput = _session.HasPendingOutput;
                    await WriteCiphertextAsync(written, cancellationToken)
                      .ConfigureAwait(false);
                    await DrainPendingOutputAsync(cancellationToken)
                      .ConfigureAwait(false);
                    position += consumed;
                    HandleWriteStatus(status, consumed, written, hadPendingOutput);
                }
                finally
                {
                    _stateLock.Release();
                }
            }
        }
        finally
        {
            EndOperation(_applicationWriteLock);
        }
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (!disposing || Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            base.Dispose(disposing);
            return;
        }

        try
        {
            Shutdown();
        }
        finally
        {
            try
            {
                // Disposing the transport first aborts pending reads and writes, so the
                // operations that still own the buffers can unwind before they are returned.
                _inner.Dispose();
            }
            finally
            {
                RequestRelease();
                base.Dispose(disposing);
            }
        }
    }

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await ShutdownAsync().ConfigureAwait(false);
        }
        finally
        {
            try
            {
                // Disposing the transport first aborts pending reads and writes, so the
                // operations that still own the buffers can unwind before they are returned.
                await _inner.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                RequestRelease();
                GC.SuppressFinalize(this);
            }
        }
    }

    private async ValueTask AuthenticateAsync(CancellationToken cancellationToken)
    {
        while (!_session.IsHandshakeComplete)
        {
            var status = _session.Handshake(
                GetCipherInput(),
                GetCipherOutput(),
                out var consumed,
                out var written);
            var hadPendingOutput = _session.HasPendingOutput;
            ConsumeCiphertext(consumed);
            await WriteCiphertextAsync(written, cancellationToken).ConfigureAwait(false);
            await DrainPendingOutputAsync(cancellationToken).ConfigureAwait(false);

            switch (status)
            {
                case TlsOperationStatus.Complete:
                    break;
                case TlsOperationStatus.NeedMoreData:
                    await ReadCiphertextAsync(cancellationToken).ConfigureAwait(false);
                    break;
                case TlsOperationStatus.DestinationTooSmall:
                    cancellationToken.ThrowIfCancellationRequested();
                    if (consumed == 0 && written == 0 && !hadPendingOutput)
                    {
                        GrowCipherOutput(isHandshake: true);
                    }
                    break;
                case TlsOperationStatus.NeedsCertificateValidation:
                    ResolveCertificateValidation();
                    break;
                case TlsOperationStatus.CertificateRequested:
                    ResolveClientCertificate();
                    break;
                case TlsOperationStatus.Closed:
                    throw new AuthenticationException("The TLS peer closed the connection during authentication.");
                default:
                    throw UnexpectedStatus(status, "handshake");
            }
        }
    }

    private TlsOperationStatus ReadSession(Span<byte> destination, out int written)
    {
        var status = _session.Read(
            GetCipherInput(),
            destination,
            out var consumed,
            out written);
        ConsumeCiphertext(consumed);
        return status;
    }

    private int ReadIntoPlaintextBuffer()
    {
        _stateLock.Wait();
        try
        {
            var status = ReadSession(GetPlainInput(), out var written);
            _plainStart = 0;
            _plainEnd = written;
            DrainPendingOutput();
            HandleBufferedReadStatus(status, written);
            return written;
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private async ValueTask<int> ReadIntoPlaintextBufferAsync(CancellationToken cancellationToken)
    {
        await _stateLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var status = ReadSession(GetPlainInput(), out var written);
            _plainStart = 0;
            _plainEnd = written;
            await DrainPendingOutputAsync(cancellationToken).ConfigureAwait(false);
            HandleBufferedReadStatus(status, written);
            return written;
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private void HandleBufferedReadStatus(TlsOperationStatus status, int written)
    {
        if (written > 0)
        {
            return;
        }

        switch (status)
        {
            case TlsOperationStatus.NeedMoreData:
            case TlsOperationStatus.Complete:
            case TlsOperationStatus.Closed:
                return;
            case TlsOperationStatus.NeedsCertificateValidation:
                ResolveCertificateValidation();
                return;
            case TlsOperationStatus.CertificateRequested:
                ResolveClientCertificate();
                return;
            default:
                throw UnexpectedStatus(status, "buffered read");
        }
    }

    internal void HandleWriteStatusForTest(
        TlsOperationStatus status,
        int consumed,
        int written,
        bool hadPendingOutput) =>
        HandleWriteStatus(status, consumed, written, hadPendingOutput);

    internal void HandleBufferedReadStatusForTest(TlsOperationStatus status, int written) =>
        HandleBufferedReadStatus(status, written);

    private void HandleWriteStatus(
        TlsOperationStatus status,
        int consumed,
        int written,
        bool hadPendingOutput)
    {
        switch (status)
        {
            case TlsOperationStatus.Complete:
                if (consumed == 0 && written == 0 && !hadPendingOutput)
                {
                    throw new IOException("TLS write made no forward progress.");
                }
                break;
            case TlsOperationStatus.DestinationTooSmall:
                if (consumed == 0 && written == 0 && !hadPendingOutput)
                {
                    GrowCipherOutput(isHandshake: false);
                }
                break;
            case TlsOperationStatus.NeedsCertificateValidation:
                ResolveCertificateValidation();
                break;
            case TlsOperationStatus.CertificateRequested:
                ResolveClientCertificate();
                break;
            case TlsOperationStatus.Closed:
                throw new IOException("The TLS peer closed the connection.");
            default:
                throw UnexpectedStatus(status, "write");
        }
    }

    private void ResolveCertificateValidation()
    {
        _ = _session.AcceptWithDefaultValidation();
    }

    private void ResolveClientCertificate()
    {
        var certificates = _authenticationOptions.ClientCertificates ??
          new X509CertificateCollection();
        X509Certificate? selected;
        if (_authenticationOptions.LocalCertificateSelectionCallback is { } callback)
        {
            using var remoteCertificate = _session.GetRemoteCertificate();
            selected = callback(
                this,
                _authenticationOptions.TargetHost ?? string.Empty,
                certificates,
                remoteCertificate,
                _session.GetAcceptableIssuers()?.ToArray() ?? []);
        }
        else
        {
            var acceptableIssuers = _session.GetAcceptableIssuers();
            selected = certificates
              .OfType<X509Certificate2>()
              .FirstOrDefault(certificate =>
                certificate.HasPrivateKey &&
                IsAcceptedClientCertificate(certificate, acceptableIssuers));
        }

        if (selected is null)
        {
            _session.SetClientCertificateContext(null);
            return;
        }

        X509Certificate2? loadedCertificate = null;
        try
        {
            var certificate = selected as X509Certificate2 ??
              (loadedCertificate = X509CertificateLoader.LoadCertificate(selected.GetRawCertData()));
            if (!certificate.HasPrivateKey)
            {
                throw new AuthenticationException(
                  "The selected TLS client certificate does not have a private key.");
            }

            _session.SetClientCertificateContext(
              SslStreamCertificateContext.Create(certificate, additionalCertificates: null));
        }
        finally
        {
            loadedCertificate?.Dispose();
        }
    }

    private static bool IsAcceptedClientCertificate(
        X509Certificate2 certificate,
        IReadOnlyList<string>? acceptableIssuers)
    {
        if (acceptableIssuers is not { Count: > 0 })
        {
            return true;
        }

        if (acceptableIssuers.Contains(certificate.Issuer, StringComparer.OrdinalIgnoreCase))
        {
            return true;
        }

        using X509Chain chain = new();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        _ = chain.Build(certificate);
        return chain.ChainElements
          .OfType<X509ChainElement>()
          .Any(element => acceptableIssuers.Contains(
            element.Certificate.Subject,
            StringComparer.OrdinalIgnoreCase));
    }

    private void ReadCiphertext()
    {
        PrepareCipherInputForRead();
        var read = _inner.Read(_cipherInput!.AsSpan(_cipherEnd));
        if (read == 0)
        {
            throw new EndOfStreamException("The TLS peer closed the connection.");
        }
        _cipherEnd += read;
    }

    private async ValueTask ReadCiphertextAsync(CancellationToken cancellationToken)
    {
        PrepareCipherInputForRead();
        var read = await _inner.ReadAsync(
            _cipherInput!.AsMemory(_cipherEnd),
            cancellationToken).ConfigureAwait(false);
        if (read == 0)
        {
            throw new EndOfStreamException("The TLS peer closed the connection.");
        }
        _cipherEnd += read;
    }

    private void PrepareCipherInputForRead()
    {
        var buffer = _cipherInput ??
          throw new ObjectDisposedException(nameof(LowLevelTlsStream));
        if (_cipherStart > 0)
        {
            buffer.AsSpan(_cipherStart, _cipherEnd - _cipherStart).CopyTo(buffer);
            _cipherEnd -= _cipherStart;
            _cipherStart = 0;
        }

        if (_cipherEnd < buffer.Length)
        {
            return;
        }

        if (buffer.Length >= MaximumCipherBufferSize)
        {
            throw new InvalidDataException(
              $"TLS input exceeded {MaximumCipherBufferSize} bytes without making progress.");
        }

        var grown = ArrayPool<byte>.Shared.Rent(
          Math.Min(MaximumCipherBufferSize, buffer.Length * 2));
        buffer.AsSpan(0, _cipherEnd).CopyTo(grown);
        ArrayPool<byte>.Shared.Return(buffer);
        _cipherInput = grown;
    }

    private ReadOnlySpan<byte> GetCipherInput() =>
      (_cipherInput ?? throw new ObjectDisposedException(nameof(LowLevelTlsStream)))
        .AsSpan(_cipherStart, _cipherEnd - _cipherStart);

    private Span<byte> GetCipherOutput() =>
      _cipherOutput ?? throw new ObjectDisposedException(nameof(LowLevelTlsStream));

    internal int CipherOutputCapacityForTest => _cipherOutput?.Length ?? 0;

    private void GrowCipherOutput(bool isHandshake = false)
    {
        var buffer = _cipherOutput ??
          throw new ObjectDisposedException(nameof(LowLevelTlsStream));
        if (buffer.Length >= MaximumCipherBufferSize)
        {
            throw isHandshake
                ? new AuthenticationException(
                    $"TLS handshake output exceeded {MaximumCipherBufferSize} bytes without making progress.")
                : new IOException(
                    $"TLS write output exceeded {MaximumCipherBufferSize} bytes without making progress.");
        }

        var grown = ArrayPool<byte>.Shared.Rent(
          Math.Min(MaximumCipherBufferSize, buffer.Length * 2));
        ArrayPool<byte>.Shared.Return(buffer);
        _cipherOutput = grown;
    }

    private Span<byte> GetPlainInput() =>
      _plainInput ?? throw new ObjectDisposedException(nameof(LowLevelTlsStream));

    internal void SavePlaintextForTest(ReadOnlySpan<byte> plaintext) =>
      SavePlaintext(plaintext);

    private void SavePlaintext(ReadOnlySpan<byte> plaintext)
    {
        var destination = _plainInput ??
          throw new ObjectDisposedException(nameof(LowLevelTlsStream));
        if (plaintext.Length > destination.Length)
        {
            var grown = ArrayPool<byte>.Shared.Rent(plaintext.Length);
            ArrayPool<byte>.Shared.Return(destination);
            _plainInput = destination = grown;
        }

        plaintext.CopyTo(destination);
        _plainStart = 0;
        _plainEnd = plaintext.Length;
    }

    private void ConsumeCiphertext(int consumed)
    {
        if ((uint)consumed > (uint)(_cipherEnd - _cipherStart))
        {
            throw new InvalidDataException("The TLS state machine consumed invalid input length.");
        }

        _cipherStart += consumed;
        if (_cipherStart == _cipherEnd)
        {
            _cipherStart = 0;
            _cipherEnd = 0;
        }
    }

    private bool TryCopyPlaintext(Span<byte> destination, out int copied)
    {
        var available = _plainEnd - _plainStart;
        if (available == 0)
        {
            copied = 0;
            return false;
        }

        copied = Math.Min(available, destination.Length);
        _plainInput!.AsSpan(_plainStart, copied).CopyTo(destination);
        _plainStart += copied;
        if (_plainStart == _plainEnd)
        {
            _plainStart = 0;
            _plainEnd = 0;
        }
        return true;
    }

    private void WriteCiphertextAlreadyLocked(int written)
    {
        if (written > 0)
        {
            _inner.Write(_cipherOutput!.AsSpan(0, written));
        }
    }

    private void WriteCiphertext(int written)
    {
        if (written == 0)
        {
            return;
        }

        _writeLock.Wait();
        try
        {
            WriteCiphertextAlreadyLocked(written);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async ValueTask WriteCiphertextAsync(
        int written,
        CancellationToken cancellationToken)
    {
        if (written == 0)
        {
            return;
        }

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await WriteCiphertextAlreadyLockedAsync(written, cancellationToken)
              .ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private ValueTask WriteCiphertextAlreadyLockedAsync(
        int written,
        CancellationToken cancellationToken) =>
      written == 0
        ? ValueTask.CompletedTask
        : _inner.WriteAsync(_cipherOutput!.AsMemory(0, written), cancellationToken);

    private void DrainPendingOutput()
    {
        if (!_session.HasPendingOutput)
        {
            return;
        }

        _writeLock.Wait();
        try
        {
            DrainPendingOutputAlreadyWriteLocked();
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async ValueTask DrainPendingOutputAsync(CancellationToken cancellationToken)
    {
        if (!_session.HasPendingOutput)
        {
            return;
        }

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await DrainPendingOutputAlreadyWriteLockedAsync(cancellationToken)
              .ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private void DrainPendingOutputAlreadyWriteLocked()
    {
        while (_session.HasPendingOutput)
        {
            var status = _session.DrainPendingOutput(GetCipherOutput(), out var written);
            if (written == 0)
            {
                if (status == TlsOperationStatus.DestinationTooSmall)
                {
                    GrowCipherOutput();
                    continue;
                }

                throw new IOException("TLS pending output could not be drained.");
            }
            _inner.Write(_cipherOutput!.AsSpan(0, written));
        }
    }

    private async ValueTask DrainPendingOutputAlreadyWriteLockedAsync(
        CancellationToken cancellationToken)
    {
        while (_session.HasPendingOutput)
        {
            var status = _session.DrainPendingOutput(GetCipherOutput(), out var written);
            if (written == 0)
            {
                if (status == TlsOperationStatus.DestinationTooSmall)
                {
                    GrowCipherOutput();
                    continue;
                }

                throw new IOException("TLS pending output could not be drained.");
            }
            await _inner.WriteAsync(
                _cipherOutput!.AsMemory(0, written),
                cancellationToken).ConfigureAwait(false);
        }
    }

    // close_notify is best effort: disposal does not fail because the peer is gone, the
    // transport was already aborted (for example by the command scheduler), or the deadline hit.
    private static bool IsShutdownFailure(Exception exception) =>
      exception is IOException or ObjectDisposedException or OperationCanceledException;

    private void Shutdown()
    {
        using CancellationTokenSource deadline = new(ShutdownTimeout);
        using var abort = deadline.Token.UnsafeRegister(s_abortTransport, _inner);
        try
        {
            _applicationWriteLock.Wait(deadline.Token);
            try
            {
                _stateLock.Wait(deadline.Token);
                try
                {
                    if (_session.IsHandshakeComplete)
                    {
                        _ = _session.Shutdown(GetCipherOutput(), out var written);
                        WriteCiphertext(written);
                        DrainPendingOutput();
                        _inner.Flush();
                    }
                }
                finally
                {
                    _stateLock.Release();
                }
            }
            finally
            {
                _applicationWriteLock.Release();
            }
        }
        catch (Exception exception) when (IsShutdownFailure(exception))
        {
        }
    }

    private async ValueTask ShutdownAsync()
    {
        using CancellationTokenSource deadline = new(ShutdownTimeout);
        await using var abort = deadline.Token.UnsafeRegister(s_abortTransport, _inner)
          .ConfigureAwait(false);
        try
        {
            await _applicationWriteLock.WaitAsync(deadline.Token).ConfigureAwait(false);
            try
            {
                await _stateLock.WaitAsync(deadline.Token).ConfigureAwait(false);
                try
                {
                    if (_session.IsHandshakeComplete)
                    {
                        _ = _session.Shutdown(GetCipherOutput(), out var written);
                        await WriteCiphertextAsync(written, deadline.Token).ConfigureAwait(false);
                        await DrainPendingOutputAsync(deadline.Token).ConfigureAwait(false);
                        await _inner.FlushAsync(deadline.Token).ConfigureAwait(false);
                    }
                }
                finally
                {
                    _stateLock.Release();
                }
            }
            finally
            {
                _applicationWriteLock.Release();
            }
        }
        catch (Exception exception) when (IsShutdownFailure(exception))
        {
        }
    }

    internal bool ResourcesReleased => Volatile.Read(ref _resourcesReleased) != 0;

    // Reads and writes count themselves in _activeOperations while they hold their outer
    // lock, and only they (and disposal's own shutdown) touch the session and buffers.
    // Disposal requests the release after shutdown and after disposing the inner stream,
    // which aborts pending I/O. The release then happens on whichever side sees both the
    // request and no active operation: disposal itself, or the last operation to unwind.
    // Interlocked operations on both fields guarantee at least one side sees the other.
    // The semaphores are never disposed, so an operation unwinding after disposal can still
    // release them.
    private void BeginOperation()
    {
        Interlocked.Increment(ref _activeOperations);
        ThrowIfDisposed();
    }

    private void EndOperation(SemaphoreSlim operationLock)
    {
        operationLock.Release();
        if (Interlocked.Decrement(ref _activeOperations) == 0 &&
            Volatile.Read(ref _releaseRequested) != 0)
        {
            ReleaseResourcesOnce();
        }
    }

    private void RequestRelease()
    {
        Interlocked.Exchange(ref _releaseRequested, 1);
        if (Volatile.Read(ref _activeOperations) == 0)
        {
            ReleaseResourcesOnce();
        }
    }

    private void ReleaseResourcesOnce()
    {
        if (Interlocked.Exchange(ref _resourcesReleased, 1) == 0)
        {
            ReleaseResources();
        }
    }

    private void ReleaseResources()
    {
        _plainStart = 0;
        _plainEnd = 0;
        _cipherStart = 0;
        _cipherEnd = 0;
        try
        {
            try
            {
                _session.Dispose();
            }
            finally
            {
                _context.Dispose();
            }
        }
        finally
        {
            ReturnBuffer(ref _cipherInput);
            ReturnBuffer(ref _cipherOutput);
            ReturnBuffer(ref _plainInput);
        }
    }

    private static void ReturnBuffer(ref byte[]? buffer)
    {
        var returned = Interlocked.Exchange(ref buffer, null);
        if (returned is not null)
        {
            ArrayPool<byte>.Shared.Return(returned);
        }
    }

    private static IOException UnexpectedStatus(TlsOperationStatus status, string operation) =>
      new($"Unexpected TLS status '{status}' during {operation}.");

    private void ThrowIfDisposed() =>
      ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
}

#endif
