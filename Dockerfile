FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish -c Release -o /app

FROM mcr.microsoft.com/dotnet/runtime-deps:8.0-jammy
RUN apt-get update && apt-get install -y --no-install-recommends libicu70 && rm -rf /var/lib/apt/lists/*

# Non-root user for sandbox isolation
RUN useradd -m -s /bin/false sandbox
WORKDIR /app
COPY --from=build /app .

# Input/output mount points
RUN mkdir -p /samples /output && chown sandbox:sandbox /samples /output

USER sandbox

ENTRYPOINT ["/app/psdecode"]
