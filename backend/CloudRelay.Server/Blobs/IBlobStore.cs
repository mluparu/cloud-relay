namespace CloudRelay.Server.Blobs;

public sealed record BlobDirectSasGrant(
    string UploadUrl,
    string DownloadUrl,
    Dictionary<string, string> UploadHeaders);

public sealed record BlobDownloadResult(
    Stream Content,
    long ContentLength,
    DateTimeOffset CreatedAtUtc);

public sealed class PayloadTooLargeException : Exception
{
    public PayloadTooLargeException(string message) : base(message) { }
}

public interface IBlobStore
{
    Task EnsureInitializedAsync(CancellationToken ct);

    Task<BlobDirectSasGrant?> TryCreateDirectSasGrantAsync(
        string blobId,
        DateTimeOffset uploadExpiresAt,
        DateTimeOffset downloadExpiresAt,
        CancellationToken ct);

    Task UploadAsync(
        string blobId,
        Stream content,
        long maxAllowedBytes,
        DateTimeOffset createdAtUtc,
        CancellationToken ct);

    Task<BlobDownloadResult?> TryOpenDownloadAsync(string blobId, CancellationToken ct);

    Task<int> DeleteExpiredAsync(DateTimeOffset cutoffUtc, long maxBlobBytes, CancellationToken ct);
}

internal sealed class BoundedReadStream : Stream
{
    private readonly Stream _inner;
    private readonly long _maxBytes;
    private long _totalRead;

    public BoundedReadStream(Stream inner, long maxBytes)
    {
        _inner = inner;
        _maxBytes = maxBytes;
    }

    public long TotalRead => _totalRead;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => _totalRead;
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        var read = _inner.Read(buffer, offset, count);
        AccountBytes(read);
        return read;
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var read = await _inner.ReadAsync(buffer, cancellationToken);
        AccountBytes(read);
        return read;
    }

    public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        var read = await _inner.ReadAsync(buffer.AsMemory(offset, count), cancellationToken);
        AccountBytes(read);
        return read;
    }

    private void AccountBytes(int read)
    {
        _totalRead += read;
        if (_totalRead > _maxBytes)
        {
            throw new PayloadTooLargeException($"Blob exceeds allowed size of {_maxBytes} bytes.");
        }
    }

    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
