
using TrivyService.Domain.Models;

namespace TrivyService.Application.Interfaces;

public interface ISbomService
{
    Task<SbomResult> GenerateAsync(
        SbomRequest request,
        CancellationToken cancellationToken = default);
}
