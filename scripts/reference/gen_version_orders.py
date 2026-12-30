#!/usr/bin/env python3
"""Regenerate the `order` of backend/test_fixtures/reference/version_order_*.json.

Each fixture lists version strings (`versions`) and how the ecosystem's own
tool orders them (`order`): row i, column j is the sign of versions[i] against
versions[j], one of `<`, `=`, `>`, or `?` when the tool rejects either string.
`services::version_semantics` evaluates every curation operator on every pair
against it, so the hand-written orderings cannot drift from the real tools
without a test failing.

A full matrix, not a rank: Maven's order is not transitive.

To add a version, append it to `versions` and run this again.

Usage: python3 scripts/reference/gen_version_orders.py [maven nuget cargo debian rpm]

Runs each tool in a throwaway container (podman, or docker with
CONTAINER_ENGINE=docker). Reference: maven-artifact's ComparableVersion,
NuGet.Versioning, node-semver (Cargo orders by SemVer precedence, and the
`semver` crate is what is being checked), Dpkg::Version, and `rpm.vercmp`.
"""
import json
import os
import pathlib
import subprocess
import sys

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / "backend/test_fixtures/reference"
ENGINE = os.environ.get("CONTAINER_ENGINE", "podman")

# Every program reads one version per line on stdin and prints the tool's name
# and version, then one row of signs per version.
JAVA = r"""
import java.util.*;import org.apache.maven.artifact.versioning.ComparableVersion;
public class Order{public static void main(String[] a){List<ComparableVersion> v=new ArrayList<>();
Scanner s=new Scanner(System.in);while(s.hasNextLine())v.add(new ComparableVersion(s.nextLine()));
System.out.println("maven-artifact "+a[0]);
for(var x:v){StringBuilder o=new StringBuilder();for(var y:v)o.append("<=>".charAt(Integer.signum(x.compareTo(y))+1));System.out.println(o);}}}
"""
CSHARP = r"""
using NuGet.Versioning;
var v=new List<NuGetVersion?>();string? l;while((l=Console.ReadLine())!=null)v.Add(NuGetVersion.TryParse(l,out var p)?p:null);
Console.WriteLine("NuGet.Versioning "+System.Diagnostics.FileVersionInfo.GetVersionInfo(typeof(NuGetVersion).Assembly.Location).FileVersion);
foreach(var x in v)Console.WriteLine(string.Concat(v.Select(y=>x==null||y==null?'?':"<=>"[Math.Sign(x.CompareTo(y))+1])));
"""
CSPROJ = """<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net9.0</TargetFramework>
<ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup>
<ItemGroup><Reference Include="NuGet.Versioning"><HintPath>DLL</HintPath></Reference></ItemGroup></Project>"""
NODE = r"""
const s=require('/usr/local/lib/node_modules/npm/node_modules/semver');
const v=require('fs').readFileSync(0,'utf8').trimEnd().split('\n').map(x=>s.parse(x));
console.log('node-semver '+require('/usr/local/lib/node_modules/npm/node_modules/semver/package.json').version);
for(const x of v)console.log(v.map(y=>x&&y?'<=>'[s.compare(x,y)+1]:'?').join(''));
"""
PERL = r"""
use Dpkg; use Dpkg::Version; my @v; while(<STDIN>){chomp; push @v,scalar Dpkg::Version->new($_,check=>1);}
print "Dpkg::Version $Dpkg::PROGVERSION\n";
for my $x(@v){print join('',map{$x&&$_?substr('<=>',($x<=>$_)+1,1):'?'}@v),"\n";}
"""
LUA = r"""
local v={} for l in io.lines() do v[#v+1]=l end
print("rpm "..rpm.expand("%{rpmversion}").."\n")
for _,x in ipairs(v) do local o={} for _,y in ipairs(v) do local c=rpm.vercmp(x,y) o[#o+1]=c<0 and "<" or c>0 and ">" or "=" end print(table.concat(o).."\n") end
"""

TOOLS = {
    "maven": (
        "docker.io/library/maven:3-eclipse-temurin-21",
        {"Order.java": JAVA},
        "J=$(ls /usr/share/maven/lib/*.jar | tr '\\n' ':'); "
        "V=$(basename /usr/share/maven/lib/maven-artifact-*.jar .jar); "
        'java -cp "$J" /w/Order.java "${V#maven-artifact-}"',
    ),
    "nuget": (
        "mcr.microsoft.com/dotnet/sdk:9.0",
        {"Program.cs": CSHARP, "p.csproj": CSPROJ},
        "cat > /tmp/in; cp -r /w /tmp/b; cd /tmp/b; "
        "D=$(find /usr/share/dotnet/sdk -maxdepth 2 -name NuGet.Versioning.dll | head -1); "
        'sed -i "s#DLL#$D#" p.csproj; dotnet build -o /tmp/o p.csproj >&2; /tmp/o/p < /tmp/in',
    ),
    "cargo": ("docker.io/library/node:22", {"order.js": NODE}, "node /w/order.js"),
    "debian": (
        "docker.io/library/debian:trixie-slim",
        {"order.pl": PERL},
        "cat > /tmp/in; (apt-get update && apt-get install -y libdpkg-perl) >/dev/null 2>&1; "
        "perl /w/order.pl < /tmp/in",
    ),
    "rpm": (
        "registry.fedoraproject.org/fedora:43",
        {"order.lua": LUA},
        "rpm --eval '%{lua:dofile(\"/w/order.lua\")}'",
    ),
}


def main(names):
    import tempfile

    for name in names:
        image, files, command = TOOLS[name]
        path = FIXTURES / f"version_order_{name}.json"
        versions = json.loads(path.read_text())["versions"]
        with tempfile.TemporaryDirectory() as work:
            for file, text in files.items():
                (pathlib.Path(work) / file).write_text(text)
            os.chmod(work, 0o755)
            out = subprocess.run(
                [ENGINE, "run", "--rm", "-i", "--security-opt", "label=disable",
                 "-v", f"{work}:/w:ro", "--entrypoint", "sh", image, "-c", command],
                input="\n".join(versions) + "\n", stdout=subprocess.PIPE, text=True, check=True,
            ).stdout.split("\n")
        rows = [line for line in out[1:] if line]
        assert len(rows) == len(versions) and all(len(r) == len(versions) for r in rows), name
        path.write_text(json.dumps({
            "_generated_by": "scripts/reference/gen_version_orders.py",
            "tool": out[0].strip(),
            "versions": versions,
            "order": rows,
        }, indent=1, ensure_ascii=False) + "\n")
        print(f"{path.name}: {len(versions)} versions, {out[0].strip()}", file=sys.stderr)


if __name__ == "__main__":
    main(sys.argv[1:] or list(TOOLS))
