using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Sas;
using CloudRelay.Server.Options;
using Microsoft.Extensions.Options;

namespace CloudRelay.Server.Blobs;

/// <summary>
/// Azure Blob Storage / Azurite backend for ephemeral E2EE blobs.
/// Supports both Direct SAS (SharedKey or Managed Identity User Delegation SAS)
/// and Blind Proxy streaming, with automatic CORS setup and strict sweeper deletion
/// for expired or oversized blobs.
/// </summary>
public sealed class AzureBlobStore : IBlobStore
{
    private readonly BlobServiceClient _serviceClient;
    private readonly BlobContainerClient _containerClient;
    private readonly ILogger<AzureBlobStore> _logger;
    private readonly SemaphoreSlim _initLock = new(1, 1);
    private readonly SemaphoreSlim _udkLock = new(1, 1);
    private volatile bool _initialized;
    private UserDelegationKey? _cachedUdk;
    private DateTimeOffset _cachedUdkExpiresAt;

    public AzureBlobStore(
        BlobServiceClient serviceClient,
        IOptions<BlobStorageOptions> options,
        ILogger<AzureBlobStore> logger)
    {
        _serviceClient = serviceClient;
        _containerClient = serviceClient.GetBlobContainerClient(options.Value.ContainerName);
        _logger = logger;
    }

    public async Task EnsureInitializedAsync(CancellationToken ct)
    {
        if (_initialized)
        {
            return;
        }

        await _initLock.WaitAsync(ct);
        try
        {
            if (_initialized)
            {
                return;
            }

            await _containerClient.CreateIfNotExistsAsync(PublicAccessType.None, cancellationToken: ct);
            await TryConfigureCorsAsync(ct);
            _initialized = true;
        }
        finally
        {
            _initLock.Release();
        }
    }

    public async Task<BlobDirectSasGrant?> TryCreateDirectSasGrantAsync(
        string blobId,
        DateTimeOffset uploadExpiresAt,
        DateTimeOffset downloadExpiresAt,
        CancellationToken ct)
    {
        await EnsureInitializedAsync(ct);
        var blobClient = _containerClient.GetBlobClient(blobId);

        var uploadBuilder = new BlobSasBuilder(BlobSasPermissions.Create | BlobSasPermissions.Write, uploadExpiresAt)
        {
            BlobContainerName = _containerClient.Name,
            BlobName = blobId,
            Resource = "b"
        };

        var downloadBuilder = new BlobSasBuilder(BlobSasPermissions.Read, downloadExpiresAt)
        {
            BlobContainerName = _containerClient.Name,
            BlobName = blobId,
            Resource = "b"
        };

        if (blobClient.CanGenerateSasUri)
        {
            var uploadUri = blobClient.GenerateSasUri(uploadBuilder);
            var downloadUri = blobClient.GenerateSasUri(downloadBuilder);
            return new BlobDirectSasGrant(
                uploadUri.ToString(),
                downloadUri.ToString(),
                new Dictionary<string, string> { ["x-ms-blob-type"] = "BlockBlob" });
        }

        try
        {
            var udk = await GetOrRefreshUserDelegationKeyAsync(downloadExpiresAt, ct);
            if (udk is null)
            {
                return null;
            }

            var uploadUri = new BlobUriBuilder(blobClient.Uri)
            {
                Sas = uploadBuilder.ToSasQueryParameters(udk, _serviceClient.AccountName)
            }.ToUri();

            var downloadUri = new BlobUriBuilder(blobClient.Uri)
            {
                Sas = downloadBuilder.ToSasQueryParameters(udk, _serviceClient.AccountName)
            }.ToUri();

            return new BlobDirectSasGrant(
                uploadUri.ToString(),
                downloadUri.ToString(),
                new Dictionary<string, string> { ["x-ms-blob-type"] = "BlockBlob" });
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Direct User Delegation SAS unavailable; falling back to blind proxy mode.");
            return null;
        }
    }

    public async Task UploadAsync(
        string blobId,
        Stream content,
        long maxAllowedBytes,
        DateTimeOffset createdAtUtc,
        CancellationToken ct)
    {
        await EnsureInitializedAsync(ct);
        var blobClient = _containerClient.GetBlobClient(blobId);

        await using var bounded = new BoundedReadStream(content, maxAllowedBytes);
        var options = new BlobUploadOptions
        {
            HttpHeaders = new BlobHttpHeaders
            {
                ContentType = "application/octet-stream",
                CacheControl = "private, max-age=300"
            }
        };

        await blobClient.UploadAsync(bounded, options, ct);
    }

    public async Task<BlobDownloadResult?> TryOpenDownloadAsync(string blobId, CancellationToken ct)
    {
        await EnsureInitializedAsync(ct);
        var blobClient = _containerClient.GetBlobClient(blobId);

        try
        {
            var response = await blobClient.DownloadStreamingAsync(cancellationToken: ct);
            var details = response.Value.Details;
            var createdAt = details.LastModified;
            return new BlobDownloadResult(response.Value.Content, details.ContentLength, createdAt);
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return null;
        }
    }

    public async Task<int> DeleteExpiredAsync(DateTimeOffset cutoffUtc, long maxBlobBytes, CancellationToken ct)
    {
        await EnsureInitializedAsync(ct);
        var deleted = 0;

        await foreach (var blobItem in _containerClient.GetBlobsAsync(cancellationToken: ct))
        {
            var timestamp = blobItem.Properties.CreatedOn ?? blobItem.Properties.LastModified;
            var isExpired = timestamp.HasValue && timestamp.Value <= cutoffUtc;
            var isOversized = maxBlobBytes > 0 && blobItem.Properties.ContentLength.HasValue && blobItem.Properties.ContentLength.Value > maxBlobBytes;

            if (isExpired || isOversized)
            {
                var deletedBlob = await _containerClient.DeleteBlobIfExistsAsync(
                    blobItem.Name,
                    DeleteSnapshotsOption.IncludeSnapshots,
                    cancellationToken: ct);

                if (deletedBlob.Value)
                {
                    deleted++;
                }
            }
        }

        return deleted;
    }

    private async Task<UserDelegationKey?> GetOrRefreshUserDelegationKeyAsync(DateTimeOffset minExpiry, CancellationToken ct)
    {
        if (_cachedUdk is not null && _cachedUdkExpiresAt > minExpiry.AddMinutes(5))
        {
            return _cachedUdk;
        }

        await _udkLock.WaitAsync(ct);
        try
        {
            if (_cachedUdk is not null && _cachedUdkExpiresAt > minExpiry.AddMinutes(5))
            {
                return _cachedUdk;
            }

            var startsOn = DateTimeOffset.UtcNow.AddMinutes(-5);
            var expiresOn = minExpiry.AddHours(1);
            var response = await _serviceClient.GetUserDelegationKeyAsync(startsOn, expiresOn, ct);
            _cachedUdk = response.Value;
            _cachedUdkExpiresAt = expiresOn;
            return _cachedUdk;
        }
        finally
        {
            _udkLock.Release();
        }
    }

    private async Task TryConfigureCorsAsync(CancellationToken ct)
    {
        try
        {
            var propsResponse = await _serviceClient.GetPropertiesAsync(ct);
            var props = propsResponse.Value;
            var hasRule = props.Cors.Any(r =>
                r.AllowedOrigins == "*" &&
                r.AllowedMethods.Contains("PUT", StringComparison.OrdinalIgnoreCase) &&
                r.AllowedMethods.Contains("GET", StringComparison.OrdinalIgnoreCase));

            if (!hasRule)
            {
                props.Cors.Add(new BlobCorsRule
                {
                    AllowedOrigins = "*",
                    AllowedMethods = "GET,PUT,OPTIONS,HEAD",
                    AllowedHeaders = "*",
                    ExposedHeaders = "*",
                    MaxAgeInSeconds = 3600
                });
                await _serviceClient.SetPropertiesAsync(props, ct);
                _logger.LogInformation("Configured Azure Blob Storage CORS rule for direct E2EE uploads.");
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Skipped runtime Blob CORS configuration (already provisioned or insufficient RBAC scope).");
        }
    }
}
