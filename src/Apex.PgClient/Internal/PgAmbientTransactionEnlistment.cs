using System.Transactions;

namespace Apex.PgClient.Internal;

/// <summary>
/// Volatile enlistment of a PostgreSQL transaction in an ambient <see cref="Transaction"/>.
/// PostgreSQL's COMMIT can still fail (deferred constraints, serialization failures), so it must
/// run while the outcome can still be changed: in <see cref="SinglePhaseCommit"/> when this is
/// the only enlistment, otherwise in <see cref="Prepare"/>.
/// </summary>
internal sealed class PgAmbientTransactionEnlistment(
    PgTransaction transaction,
    TimeSpan? rollbackTimeout = null) : ISinglePhaseNotification
{
    internal static readonly TimeSpan DefaultRollbackTimeout = TimeSpan.FromSeconds(5);

    private const int StateActive = 0;
    private const int StateCommitting = 1;
    private const int StateRollbackRequested = 2;
    private const int StateCommitted = 3;
    private const int StateEnded = 4;

    private readonly TimeSpan _rollbackTimeout = rollbackTimeout ?? DefaultRollbackTimeout;
    private int _state = StateActive;

    public void SinglePhaseCommit(SinglePhaseEnlistment singlePhaseEnlistment)
    {
        ArgumentNullException.ThrowIfNull(singlePhaseEnlistment);
        if (Interlocked.CompareExchange(ref _state, StateCommitting, StateActive) != StateActive)
        {
            singlePhaseEnlistment.Aborted(
                new TransactionAbortedException("The PostgreSQL ambient transaction has already ended."));
            return;
        }

        var error = TryCommit(out var inDoubt);
        if (error is null)
        {
            Volatile.Write(ref _state, StateCommitted);
            singlePhaseEnlistment.Committed();
        }
        else
        {
            Volatile.Write(ref _state, StateEnded);
            if (inDoubt)
            {
                singlePhaseEnlistment.InDoubt(error);
            }
            else
            {
                singlePhaseEnlistment.Aborted(error);
            }
        }
    }

    // Other resources share the transaction and PostgreSQL takes no part in two-phase commit
    // here, so COMMIT runs now: a failure aborts the whole transaction before anyone commits.
    // The limit is the reverse case: if a resource prepared after this one votes to abort,
    // PostgreSQL has already committed and cannot roll back.
    public void Prepare(PreparingEnlistment preparingEnlistment)
    {
        ArgumentNullException.ThrowIfNull(preparingEnlistment);
        if (Interlocked.CompareExchange(ref _state, StateCommitting, StateActive) != StateActive)
        {
            preparingEnlistment.ForceRollback(
                new TransactionAbortedException("The PostgreSQL ambient transaction has already ended."));
            return;
        }

        var error = TryCommit(out _);
        if (error is null)
        {
            Volatile.Write(ref _state, StateCommitted);
            preparingEnlistment.Prepared();
        }
        else
        {
            Volatile.Write(ref _state, StateEnded);
            preparingEnlistment.ForceRollback(error);
        }
    }

    public void Commit(Enlistment enlistment)
    {
        ArgumentNullException.ThrowIfNull(enlistment);
        enlistment.Done();
    }

    public void Rollback(Enlistment enlistment) => HandleRollback(enlistment);

    public void InDoubt(Enlistment enlistment) => HandleRollback(enlistment);

    private void HandleRollback(Enlistment enlistment)
    {
        ArgumentNullException.ThrowIfNull(enlistment);
        try
        {
            while (true)
            {
                var state = Volatile.Read(ref _state);
                if (state == StateActive)
                {
                    if (Interlocked.CompareExchange(ref _state, StateEnded, StateActive) == StateActive)
                    {
                        RollbackBestEffort();
                        break;
                    }

                    continue;
                }

                if (state == StateCommitting)
                {
                    if (Interlocked.CompareExchange(
                        ref _state,
                        StateRollbackRequested,
                        StateCommitting) == StateCommitting)
                    {
                        // Prepare/SinglePhaseCommit already owns the active COMMIT attempt; do not
                        // enqueue a concurrent ROLLBACK behind it.
                        break;
                    }

                    continue;
                }

                // StateCommitted, StateRollbackRequested, or StateEnded: nothing to do.
                break;
            }
        }
        finally
        {
            enlistment.Done();
        }
    }

    private void RollbackBestEffort()
    {
        if (transaction.IsCompleted)
        {
            return;
        }

        var connection = transaction.Connection;
        if (!connection.IsUsable || connection.IsCopyActive || connection.HasActiveReader)
        {
            // Either the session is already unusable, or a COPY / row reader holds the scheduler
            // barrier (calling RollbackAsync would throw InvalidOperationException or deadlock
            // System.Transactions). Abort the transport so PostgreSQL rolls back on disconnect
            // and the connection is never returned to a pool with an open transaction.
            connection.AbortForAmbientTransaction(
                new TransactionAbortedException(
                    "The PostgreSQL connection was aborted while rolling back an ambient transaction."));
            transaction.MarkCompleted();
            return;
        }

        try
        {
            var rollbackTask = transaction.RollbackAsync(CancellationToken.None).AsTask();
            if (!rollbackTask.Wait(_rollbackTimeout))
            {
                connection.AbortForAmbientTransaction(
                    new TimeoutException("Timed out rolling back the PostgreSQL ambient transaction."));
                transaction.MarkCompleted();
                _ = rollbackTask.ContinueWith(
                    static task => _ = task.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
        catch (Exception exception)
        {
            // Never allow an unhandled exception to escape Rollback/InDoubt (which may execute on
            // a System.Transactions timeout thread and terminate the process). If ROLLBACK did not
            // complete cleanly, abort the transport so the connection cannot return to a pool with
            // an open transaction.
            if (!transaction.IsCompleted)
            {
                connection.AbortForAmbientTransaction(exception);
                transaction.MarkCompleted();
            }
        }
    }

    private Exception? TryCommit(out bool inDoubt)
    {
        inDoubt = false;
        if (Volatile.Read(ref _state) == StateRollbackRequested)
        {
            RollbackBestEffort();
            return new TransactionAbortedException(
                "The PostgreSQL ambient transaction was rolled back before COMMIT.");
        }

        PgConnection.CommitAttemptState attempt = new();
        try
        {
            transaction.CommitAmbientAsync(attempt).AsTask().GetAwaiter().GetResult();
            return null;
        }
        catch (Exception exception)
        {
            // Report InDoubt only when COMMIT was actually written/sent for a non-failed
            // transaction and no definitive completion arrived from PostgreSQL. Pre-send failures
            // (disposed/dead connection, active COPY or row reader, or an already-failed
            // transaction) could never have committed on the server.
            inDoubt = attempt.CommitStarted &&
                      !transaction.IsCompleted &&
                      exception is not TransactionException;
            if (!transaction.IsCompleted)
            {
                transaction.Connection.AbortForAmbientTransaction(exception);
                transaction.MarkCompleted();
            }

            return exception;
        }
    }
}
