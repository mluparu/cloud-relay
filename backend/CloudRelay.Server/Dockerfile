FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY nuget.config ./
COPY backend/CloudRelay.ServiceDefaults/CloudRelay.ServiceDefaults.csproj backend/CloudRelay.ServiceDefaults/
COPY backend/CloudRelay.Server/CloudRelay.Server.csproj backend/CloudRelay.Server/
RUN dotnet restore backend/CloudRelay.Server/CloudRelay.Server.csproj

COPY backend/CloudRelay.ServiceDefaults/ backend/CloudRelay.ServiceDefaults/
COPY backend/CloudRelay.Server/ backend/CloudRelay.Server/
RUN dotnet publish backend/CloudRelay.Server/CloudRelay.Server.csproj -c Release -o /app/publish /p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
ENV ASPNETCORE_URLS=http://+:8080
EXPOSE 8080

COPY --from=build /app/publish .
ENTRYPOINT ["dotnet", "CloudRelay.Server.dll"]
