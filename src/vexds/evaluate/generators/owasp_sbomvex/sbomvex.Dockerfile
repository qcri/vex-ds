# OWASP SBOM-VEX-Taint-Analysis (C# / .NET 10, Microsoft Agent Framework) as a CLI image.
# Build context: a checkout of https://github.com/OWASP/SBOM-VEX-Taint-Analysis at the
# registry entry's `source_commit` (runner.py clones it into the tool cache):
#   docker build -f sbomvex.Dockerfile -t vexds-owasp-sbomvex:<commit12> <checkout>
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish SbomVexAgent/SbomVexAgent.csproj -c Release -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0
COPY --from=build /app /app
WORKDIR /run
ENTRYPOINT ["dotnet", "/app/SbomVexAgent.dll"]
