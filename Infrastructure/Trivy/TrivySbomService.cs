using System.Diagnostics;
using System.Text.Json;
using TrivyService.Application.Interfaces;
using TrivyService.Domain.Models;

namespace TrivyService.Infrastructure.Trivy;

public class TrivySbomService : ISbomService
{
    private readonly ILogger<TrivySbomService> _logger;

    public TrivySbomService(
        ILogger<TrivySbomService> logger)
    {
        _logger = logger;
    }

    public async Task<SbomResult> GenerateAsync(
        SbomRequest request,
        CancellationToken cancellationToken = default)
    {
        var result = new SbomResult
        {
            AssetId = request.AssetId,
            ScanRunId = request.ScanRunId,
            Source = request.Source
        };

        if (string.IsNullOrWhiteSpace(request.Source))
        {
            result.Success = false;
            result.Error = "Repository source is required.";

            return result;
        }

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = "docker",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            startInfo.ArgumentList.Add("run");
            startInfo.ArgumentList.Add("--rm");
            startInfo.ArgumentList.Add("aquasec/trivy:latest");
            startInfo.ArgumentList.Add("repo");
            startInfo.ArgumentList.Add("--scanners");
            startInfo.ArgumentList.Add("vuln");
            startInfo.ArgumentList.Add("--format");
            startInfo.ArgumentList.Add("cyclonedx");
            startInfo.ArgumentList.Add(request.Source);

            using var process = new Process
            {
                StartInfo = startInfo
            };

            process.Start();

            var outputTask =
                process.StandardOutput.ReadToEndAsync(cancellationToken);

            var errorTask =
                process.StandardError.ReadToEndAsync(cancellationToken);

            await process.WaitForExitAsync(cancellationToken);

            var output = await outputTask;
            var error = await errorTask;

            if (process.ExitCode != 0)
            {
                result.Success = false;

                result.Error = string.IsNullOrWhiteSpace(error)
                    ? $"Trivy SBOM generation failed. Exit code: {process.ExitCode}."
                    : error;

                return result;
            }

            if (string.IsNullOrWhiteSpace(output))
            {
                result.Success = false;
                result.Error = "Trivy returned an empty SBOM.";

                return result;
            }

            using var document = JsonDocument.Parse(output);

            var root = document.RootElement;

            if (!root.TryGetProperty(
                    "bomFormat", out var bomFormat) ||
                !string.Equals(
                    bomFormat.GetString(),
                    "CycloneDX",
                    StringComparison.OrdinalIgnoreCase))
            {
                result.Success = false;
                result.Error = "Trivy did not return a valid CycloneDX SBOM.";

                return result;
            }

            result.SbomContent = output;
            result.Success = true;

            _logger.LogInformation(
                "SBOM generated successfully. AssetId: {AssetId}, ScanRunId: {ScanRunId}, Independent: {IsIndependent}",
                request.AssetId,
                request.ScanRunId,
                request.ScanRunId == null);

            return result;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(
                ex,
                "SBOM generation failed. AssetId: {AssetId}",
                request.AssetId);

            result.Success = false;
            result.Error = ex.Message;

            return result;
        }
    }
}
