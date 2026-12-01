FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json Doorman.slnx ./
COPY src/Doorman/ src/Doorman/
RUN dotnet publish src/Doorman/Doorman.csproj -c Release -o /out

FROM mcr.microsoft.com/dotnet/aspnet:10.0
ARG LITESTREAM_VERSION=0.5.18
ADD https://github.com/benbjohnson/litestream/releases/download/v${LITESTREAM_VERSION}/litestream-${LITESTREAM_VERSION}-linux-x86_64.tar.gz /tmp/litestream.tar.gz
RUN tar -C /usr/local/bin -xzf /tmp/litestream.tar.gz litestream && rm /tmp/litestream.tar.gz
RUN apt-get update && apt-get install -y --no-install-recommends sqlite3 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /out .
COPY litestream.yml /etc/litestream.yml
ENV ASPNETCORE_ENVIRONMENT=Production ASPNETCORE_URLS=http://+:8080
EXPOSE 8080
ENTRYPOINT ["litestream", "replicate", "-exec", "dotnet /app/Doorman.dll"]
