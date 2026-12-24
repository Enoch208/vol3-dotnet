# The Linux test guest for vol3-dotnet, and the tools that boot it. Used by build.sh.

# .NET 8 and .NET 10 runtimes for the guest, taken from Microsoft's own images.
FROM --platform=linux/amd64 mcr.microsoft.com/dotnet/aspnet:8.0 AS runtime8
FROM --platform=linux/amd64 mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime10

# PowerShell 7.5 carries .NET 9 and PowerShell 7.4 carries .NET 8.
FROM ubuntu:24.04 AS powershell
ARG PWSH_NET9=7.5.13
ARG PWSH_NET8=7.4.22
ADD https://github.com/PowerShell/PowerShell/releases/download/v${PWSH_NET9}/powershell-${PWSH_NET9}-linux-x64.tar.gz /net9.tar.gz
ADD https://github.com/PowerShell/PowerShell/releases/download/v${PWSH_NET8}/powershell-${PWSH_NET8}-linux-x64.tar.gz /net8.tar.gz
RUN mkdir /pwsh75 /pwsh74 \
 && tar -xzf /net9.tar.gz -C /pwsh75 \
 && tar -xzf /net8.tar.gz -C /pwsh74 \
 && chmod +x /pwsh75/pwsh /pwsh74/pwsh

# The demo apps are portable, so they are built on the host's own architecture.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS apps
COPY apps /src
RUN set -e; for app in payload loader web; do dotnet build /src/$app -c Release --nologo -v q; done
RUN set -e; mkdir /apps; \
    for app in payload loader web; do for target in net8.0 net10.0; do \
        cp -r /src/$app/bin/Release/$target /apps/$app-$target; \
    done; done

# The guest's root filesystem. build.sh turns it into a disk image.
FROM --platform=linux/amd64 ubuntu:24.04 AS guest
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates iproute2 libgcc-s1 libssl3t64 libstdc++6 zlib1g \
 && rm -rf /var/lib/apt/lists/*
COPY --from=runtime8 /usr/share/dotnet /usr/lib/dotnet
COPY --from=runtime10 /usr/share/dotnet /usr/lib/dotnet
COPY --from=powershell /pwsh75 /opt/pwsh75
COPY --from=powershell /pwsh74 /opt/pwsh74
COPY --from=apps /apps /srv/apps
COPY demo.ps1 /srv/demo.ps1
COPY init /init
RUN chmod +x /init

# dwarf2json makes the kernel symbol table that Volatility needs.
FROM golang:1.23 AS dwarf2json
RUN go install github.com/volatilityfoundation/dwarf2json@v0.9.0

# Everything guest.sh needs: QEMU, disk tools, and dwarf2json.
FROM ubuntu:24.04 AS tools
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl e2fsprogs python3 qemu-system-x86 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=dwarf2json /go/bin/dwarf2json /usr/local/bin/dwarf2json
