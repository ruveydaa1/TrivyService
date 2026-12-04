namespace TrivyService.Domain.Models;

public class SbomResult
{
    public int AssetId { get; set; }

    public int? ScanRunId { get; set; }

    public bool Success { get; set; }

    public string Source { get; set; } = string.Empty;

    public string Format { get; set; } = "CycloneDX";

    public string SbomContent { get; set; } = string.Empty;

    public string Error { get; set; } = string.Empty;
}
