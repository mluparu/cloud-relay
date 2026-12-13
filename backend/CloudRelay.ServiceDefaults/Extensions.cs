using System.Diagnostics;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenTelemetry;
using OpenTelemetry.Metrics;
using OpenTelemetry.Trace;

namespace Microsoft.Extensions.Hosting;

/// <summary>
/// Shared Aspire ServiceDefaults configured for strict zero-PII observability:
/// - Scrubbed/never logged: query strings, SAS tokens, signatures, raw apiKey / X-Api-Key headers,
///   hostSecret, room identifiers, and E2EE ciphertexts.
/// - Intentionally emitted (non-PII): <c>relay.app</c> (application slug) and <c>relay.key_id</c>
///   (configured alias or salted telemetry hash) for per-app traffic &amp; cost analysis.
/// </summary>
public static class ServiceDefaultsExtensions
{
    public const string RelayMeterName = "CloudRelay.Server";
    private const string HealthEndpointPath = "/health";
    private const string AlivenessEndpointPath = "/alive";

    public static TBuilder AddServiceDefaults<TBuilder>(this TBuilder builder)
        where TBuilder : IHostApplicationBuilder
    {
        builder.ConfigureOpenTelemetry();
        builder.AddDefaultHealthChecks();
        builder.Services.AddServiceDiscovery();

        builder.Services.ConfigureHttpClientDefaults(http =>
        {
            http.AddStandardResilienceHandler();
            http.AddServiceDiscovery();
        });

        return builder;
    }

    public static TBuilder ConfigureOpenTelemetry<TBuilder>(this TBuilder builder)
        where TBuilder : IHostApplicationBuilder
    {
        builder.Logging.AddOpenTelemetry(logging =>
        {
            logging.IncludeFormattedMessage = true;
            logging.IncludeScopes = false;
        });

        builder.Services.AddOpenTelemetry()
            .WithMetrics(metrics =>
            {
                metrics.AddMeter(RelayMeterName)
                    .AddAspNetCoreInstrumentation()
                    .AddHttpClientInstrumentation()
                    .AddRuntimeInstrumentation();
            })
            .WithTracing(tracing =>
            {
                tracing.AddSource(builder.Environment.ApplicationName)
                    .AddProcessor(new ZeroPiiActivityProcessor())
                    .AddAspNetCoreInstrumentation(options =>
                    {
                        options.Filter = ctx =>
                            !ctx.Request.Path.StartsWithSegments(HealthEndpointPath) &&
                            !ctx.Request.Path.StartsWithSegments(AlivenessEndpointPath);
                    })
                    .AddHttpClientInstrumentation();
            });

        builder.AddOpenTelemetryExporters();
        return builder;
    }

    private static TBuilder AddOpenTelemetryExporters<TBuilder>(this TBuilder builder)
        where TBuilder : IHostApplicationBuilder
    {
        var useOtlpExporter = !string.IsNullOrWhiteSpace(builder.Configuration["OTEL_EXPORTER_OTLP_ENDPOINT"]);
        if (useOtlpExporter)
        {
            builder.Services.AddOpenTelemetry().UseOtlpExporter();
        }

        return builder;
    }

    public static TBuilder AddDefaultHealthChecks<TBuilder>(this TBuilder builder)
        where TBuilder : IHostApplicationBuilder
    {
        builder.Services.AddHealthChecks()
            .AddCheck("self", () => HealthCheckResult.Healthy(), ["live"]);

        return builder;
    }

    public static WebApplication MapDefaultEndpoints(this WebApplication app)
    {
        app.MapHealthChecks(HealthEndpointPath);
        app.MapHealthChecks(AlivenessEndpointPath, new HealthCheckOptions
        {
            Predicate = r => r.Tags.Contains("live")
        });

        return app;
    }

    /// <summary>
    /// Strips query strings, full URL queries containing secrets/signatures/SAS tokens,
    /// and raw API keys/headers from all OpenTelemetry spans while preserving non-PII
    /// tags such as <c>relay.app</c> and <c>relay.key_id</c>.
    /// </summary>
    internal sealed class ZeroPiiActivityProcessor : BaseProcessor<Activity>
    {
        public override void OnEnd(Activity data)
        {
            data.SetTag("url.query", null);
            data.SetTag("http.query", null);
            data.SetTag("http.request.header.x-api-key", null);
            data.SetTag("http.request.header.x_api_key", null);
            data.SetTag("apiKey", null);
            data.SetTag("api_key", null);
            data.SetTag("hostSecret", null);
            data.SetTag("room", null);

            if (data.GetTagItem("url.full") is string fullUrl)
            {
                var qIdx = fullUrl.IndexOf('?');
                if (qIdx >= 0)
                {
                    data.SetTag("url.full", fullUrl[..qIdx]);
                }
            }

            if (data.GetTagItem("http.url") is string httpUrl)
            {
                var qIdx = httpUrl.IndexOf('?');
                if (qIdx >= 0)
                {
                    data.SetTag("http.url", httpUrl[..qIdx]);
                }
            }
        }
    }
}
