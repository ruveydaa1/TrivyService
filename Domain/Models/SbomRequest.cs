namespace TrivyService.Domain.Models;

public class SbomRequest
{
    public int AssetId { get; set; }

    public int? ScanRunId { get; set; }

    public string Source { get; set; } = string.Empty;
}
