using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;

namespace Apex.SqlClient.Internal;

internal static class SqlClientDiagnostics
{
    public static bool IsEnabled
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => SqlClientFeatures.EnableDiagnostics && Instruments.IsEnabled;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Activity? StartQuery(
        string system,
        string database,
        string host,
        int port,
        string operation) =>
      SqlClientFeatures.EnableDiagnostics
        ? Instruments.StartQuery(system, database, host, port, operation)
        : null;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void SetTag(Activity? activity, string key, object? value)
    {
        if (SqlClientFeatures.EnableDiagnostics && activity is not null)
        {
            Instruments.SetTag(activity, key, value);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void SetError(Activity? activity, string? description)
    {
        if (SqlClientFeatures.EnableDiagnostics && activity is not null)
        {
            Instruments.SetError(activity, description);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void DisposeActivity(Activity? activity)
    {
        if (SqlClientFeatures.EnableDiagnostics && activity is not null)
        {
            Instruments.DisposeActivity(activity);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void RecordQuery(
        TimeSpan elapsed,
        string system,
        string operation,
        Exception? exception)
    {
        if (SqlClientFeatures.EnableDiagnostics)
        {
            Instruments.RecordQuery(elapsed, system, operation, exception);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void FinishQuery(
        Activity? activity,
        TimeSpan elapsed,
        string system,
        string operation,
        Exception? exception)
    {
        if (SqlClientFeatures.EnableDiagnostics)
        {
            Instruments.FinishQuery(activity, elapsed, system, operation, exception);
        }
    }

    private static class Instruments
    {
        public static readonly ActivitySource ActivitySource = new("Apex.SqlClient");
        private static readonly Meter s_meter = new("Apex.SqlClient");
        private static readonly Histogram<double> s_queryDuration =
          s_meter.CreateHistogram<double>("db.client.operation.duration", "s");
        private static readonly Counter<long> s_queryErrors =
          s_meter.CreateCounter<long>("db.client.operation.errors");

        public static bool IsEnabled
        {
            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            get => ActivitySource.HasListeners() || s_queryDuration.Enabled || s_queryErrors.Enabled;
        }

        public static Activity? StartQuery(
            string system,
            string database,
            string host,
            int port,
            string operation)
        {
            if (!ActivitySource.HasListeners())
            {
                return null;
            }

            var activity = ActivitySource.StartActivity("db.query", ActivityKind.Client);
            if (activity is not null)
            {
                activity.SetTag("db.system.name", system);
                activity.SetTag("db.namespace", database);
                activity.SetTag("server.address", host);
                activity.SetTag("server.port", port);
                activity.SetTag("db.operation.name", operation);
            }

            return activity;
        }

        public static void SetTag(Activity activity, string key, object? value) =>
          activity.SetTag(key, value);

        public static void SetError(Activity activity, string? description) =>
          activity.SetStatus(ActivityStatusCode.Error, description);

        public static void DisposeActivity(Activity activity) =>
          activity.Dispose();

        public static void FinishQuery(
            Activity? activity,
            TimeSpan elapsed,
            string system,
            string operation,
            Exception? exception)
        {
            try
            {
                RecordQuery(elapsed, system, operation, exception);
            }
            finally
            {
                activity?.Dispose();
            }
        }

        public static void RecordQuery(
            TimeSpan elapsed,
            string system,
            string operation,
            Exception? exception)
        {
            var recordDuration = s_queryDuration.Enabled;
            var recordError = exception is not null && s_queryErrors.Enabled;
            if (!recordDuration && !recordError)
            {
                return;
            }

            TagList tags = default;
            tags.Add("db.system.name", system);
            tags.Add("db.operation.name", operation);
            if (recordDuration)
            {
                s_queryDuration.Record(elapsed.TotalSeconds, tags);
            }

            if (recordError)
            {
                tags.Add("error.type", exception!.GetType().FullName);
                s_queryErrors.Add(1, tags);
            }
        }
    }
}
