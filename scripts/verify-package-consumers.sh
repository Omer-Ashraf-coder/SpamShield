#!/usr/bin/env bash
set -euo pipefail

# Start with empty package and project directories and connect only to the approved
# public dependency source. All SpamShield packages must come from the built feed.
consumer="$(mktemp -d)"
trap 'rm -rf -- "$consumer"' EXIT
mkdir -p "$consumer/feed"
cp artifacts/*.nupkg "$consumer/feed/"
cp Directory.Build.props "$consumer/"
cat > "$consumer/NuGet.Config" <<'CONFIG'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="built-preview" value="./feed" />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
  <packageSourceMapping>
    <clear />
    <packageSource key="built-preview">
      <package pattern="SpamShield" />
      <package pattern="SpamShield.*" />
    </packageSource>
    <packageSource key="nuget.org">
      <package pattern="*" />
    </packageSource>
  </packageSourceMapping>
  <auditSources>
    <clear />
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
  </auditSources>
</configuration>
CONFIG

for demo in AspNetCoreDemo RegistrationDemo; do
    mkdir -p "$consumer/$demo"
    cp examples/"$demo"/*.cs examples/"$demo"/"$demo".csproj "$consumer/$demo/"
    project="$consumer/$demo/$demo.csproj"
    dotnet restore "$project" -p:UsePackedSpamShield=true --configfile "$consumer/NuGet.Config" --packages "$consumer/nuget"
    dotnet build "$project" -p:UsePackedSpamShield=true -c Release --no-restore
    if [[ "$demo" == "AspNetCoreDemo" ]]; then
        dotnet run --project "$project" -p:UsePackedSpamShield=true -c Release --no-build --no-restore -- --self-test
    else
        dotnet run --project "$project" -p:UsePackedSpamShield=true -c Release --no-build --no-restore
        for mode in --verification-guard --verification-challenge --sendgrid-feedback --turnstile; do
            dotnet run --project "$project" -p:UsePackedSpamShield=true -c Release --no-build --no-restore -- "$mode"
        done
        dotnet run --project "$project" -p:UsePackedSpamShield=true -c Release --no-build --no-restore -- --load-test 1000 8
    fi
done
