using Microsoft.AspNetCore.Mvc;
using TrivyService.Application.Interfaces;
using TrivyService.Domain.Models;

namespace TrivyService.Controllers;

[ApiController]
[Route("api/trivy")]
public class TrivyController : ControllerBase
{
    private readonly ITrivyService _trivyService;
    private readonly ISbomService _sbomService;

    public TrivyController(
        ITrivyService trivyService,
        ISbomService sbomService)
    {
        _trivyService = trivyService;
        _sbomService = sbomService;
    }

    [HttpPost("scan")]
    public async Task<IActionResult> Scan(
        [FromBody] ScanRequest request,
        CancellationToken cancellationToken)
    {
        var result =
            await _trivyService.ScanAsync(request, cancellationToken);

        return Ok(result);
    }

    [HttpPost("sbom")]
    public async Task<IActionResult> GenerateSbom(
       [FromBody] SbomRequest request,
       CancellationToken cancellationToken)
    {
        var result = await _sbomService.GenerateAsync(
            request,
            cancellationToken);

        if (!result.Success)
        {
            return BadRequest(result);
        }

        return Ok(result);
    }
}
