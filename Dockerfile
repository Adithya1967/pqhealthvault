# Build stage
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# Copy solution and project files for layer caching
COPY PqHealthVault.slnx ./
COPY src/PqHealthVault.Web/PqHealthVault.Web.csproj src/PqHealthVault.Web/
COPY tests/PqHealthVault.Tests/PqHealthVault.Tests.csproj tests/PqHealthVault.Tests/
RUN dotnet restore src/PqHealthVault.Web/PqHealthVault.Web.csproj

# Copy source and publish
COPY src/PqHealthVault.Web/ src/PqHealthVault.Web/
RUN dotnet publish src/PqHealthVault.Web/PqHealthVault.Web.csproj -c Release -o /app/publish --no-restore

# Runtime stage
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS final
WORKDIR /app

# Create non-root user and persistent data directories outside wwwroot
RUN mkdir -p /data/db /data/encrypted /data/keystore /data/dataprotection \
    && chown -R $APP_UID:$APP_UID /data /app

USER $APP_UID

COPY --from=build --chown=$APP_UID:$APP_UID /app/publish .

ENV ASPNETCORE_URLS=http://+:8080 \
    ASPNETCORE_ENVIRONMENT=Production \
    ConnectionStrings__DefaultConnection="Data Source=/data/db/pqhealthvault.db" \
    Storage__EncryptedFilesPath="/data/encrypted" \
    Security__KeyStorePath="/data/keystore" \
    Security__DataProtectionKeysPath="/data/dataprotection" \
    Security__SeedDemoData="false"

EXPOSE 8080
VOLUME ["/data"]

ENTRYPOINT ["dotnet", "PqHealthVault.Web.dll"]
