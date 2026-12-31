# Public package observations only. Never authorize installation or execution.
#requires -Version 7.4
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:PROVIDER_KIND -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or
    $env:GITHUB_EVENT_NAME -ne 'workflow_dispatch' -or $env:GITHUB_RUN_ATTEMPT -ne '1' -or
    !$env:ImageVersion -or !$env:ImageOS -or !$env:WORKFLOW_COMMIT -or
    $env:WORKFLOW_COMMIT -ne $env:GITHUB_SHA) { throw 'Unexpected execution context' }
Set-Location -LiteralPath $PSScriptRoot
function Need($condition,$reason) { if (!$condition) {throw $reason} }
function Sha($file) { (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() }
function HashBytes([byte[]]$data) { [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($data)).ToLowerInvariant() }
function UtcNow { [datetime]::UtcNow.ToString('o') }
$r=[ordered]@{
 format=1; started=(UtcNow); outcome='INCOMPLETE'; decision='REVIEW_REQUIRED'
 run=[ordered]@{provider='GitHub'; image=$env:ImageOS; version=$env:ImageVersion; label='windows-2025'
  os=[Environment]::OSVersion.VersionString; architecture=$env:RUNNER_ARCH; runner=$env:PROVIDER_KIND
  workflow=$env:GITHUB_WORKFLOW_REF; commit=$env:GITHUB_SHA; repository=$env:GITHUB_REPOSITORY
  repositoryId=$env:GITHUB_REPOSITORY_ID; runId=$env:GITHUB_RUN_ID; attempt=$env:GITHUB_RUN_ATTEMPT}
 source=@{}; tools=@{}; packages=@(); commands=@(); errors=@()
 limits='External review of runner, attestation, policy, trust anchors, timestamps, cached online responses and all diagnostics required. No package admission.'
}
foreach($n in 'verify-public-packages.ps1','EXPECTED_IDENTITIES.json','VERIFICATION_RECEIPT_SCHEMA.json','verification-workflow.yml'){ $r.source[$n]=Sha $n }
$expected=Get-Content -Raw -LiteralPath EXPECTED_IDENTITIES.json | ConvertFrom-Json
function Tool($file) {
 $v=(Get-Item -LiteralPath $file).VersionInfo
 return @{name=[IO.Path]::GetFileName($file);sha256=(Sha $file);version=$v.FileVersion}
}
function Observe($exe,[string[]]$options) {
 $lines=@(& $exe @options 2>&1 | ForEach-Object { $_.ToString() })
 $rc=$LASTEXITCODE
 $warn=@($lines | Where-Object {$_ -match 'warn|NU[0-9]{4}|error|revocation|untrusted|invalid|unable|offline'})
 $r.commands+=@{tool=[IO.Path]::GetFileName($exe);args=$options;exit=$rc;diagnostics=$warn;raw=$lines}
 if ($rc -ne 0) { $r.errors+="tool exit $rc" }
}
function Certificate($cert) {
 @{sha256=(HashBytes $cert.RawData);subject=$cert.Subject;issuer=$cert.Issuer;serial=$cert.SerialNumber
   from=$cert.NotBefore.ToUniversalTime().ToString('o');until=$cert.NotAfter.ToUniversalTime().ToString('o')
   eku=@($cert.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.37'} | ForEach-Object {$_.EnhancedKeyUsages.Value})}
}
function ChainResult($cert,$pool,$when,$purpose) {
 $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
 try {
  $policy=$chain.ChainPolicy
  $policy.RevocationMode='Online';$policy.RevocationFlag='ExcludeRoot';$policy.VerificationFlags='NoFlag'
  $policy.VerificationTime=$when;$policy.UrlRetrievalTimeout=[timespan]::FromSeconds(15)
  $policy.ExtraStore.AddRange($pool)
  [void]$policy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($purpose))
  $ok=$chain.Build($cert)
  return @{time=$when.ToUniversalTime().ToString('o');eku=$purpose;mode='Online/ExcludeRoot';ok=$ok
    status=@($chain.ChainStatus | ForEach-Object {$_.Status.ToString()})
    path=@($chain.ChainElements | ForEach-Object { @{cert=(Certificate $_.Certificate);status=@($_.ChainElementStatus | ForEach-Object {$_.Status.ToString()})} })}
 } finally {$chain.Dispose()}
}
function SignerFacts($si,$pool,$role) {
 $cs='1.3.6.1.5.5.7.3.3';$ts='1.3.6.1.5.5.7.3.8'
 $cert=$si.Certificate
 $f=[ordered]@{role=$role;cert=(Certificate $cert);now=(ChainResult $cert $pool ([datetime]::UtcNow) $cs)
    signedOids=@($si.SignedAttributes | ForEach-Object {$_.Oid.Value});timestamps=@()}
 $expect=if($role -eq 'repository'){'NuGet.org Repository'}else{'Microsoft Corporation'}
 if (!$f.cert.subject.Contains($expect) -or $f.cert.eku -notcontains $cs) { $r.errors+="identity/EKU $role" }
 foreach($a in $si.UnsignedAttributes) {
  if($a.Oid.Value -notin '1.2.840.113549.1.9.16.2.14','1.3.6.1.4.1.311.3.3.1'){continue}
  foreach($value in $a.Values) {
   $token=$null; $used=0; $tsa=$null
   $raw=[ReadOnlyMemory[byte]]::new($value.RawData)
   Need ([Security.Cryptography.Pkcs.Rfc3161TimestampToken]::TryDecode($raw,[ref]$token,[ref]$used) -and $used -eq $raw.Length) 'RFC3161 DER'
   $linked=$token.VerifySignatureForSignerInfo($si,[ref]$tsa,$null)
   Need $linked 'timestamp binding'
   $when=$token.TokenInfo.Timestamp.UtcDateTime
   $stampPool=$token.AsSignedCms().Certificates
   $stamp=@{linked=$linked;utc=$when.ToString('o');tsa=(Certificate $tsa);tokenSha256=(HashBytes $value.RawData)
     policy=$token.TokenInfo.PolicyId.Value;signerAtTime=(ChainResult $cert $pool $when $cs)
     tsaAtTime=(ChainResult $tsa $stampPool $when $ts);tsaNow=(ChainResult $tsa $stampPool ([datetime]::UtcNow) $ts)}
   $f.timestamps+=$stamp
   if(!$stamp.tsaAtTime.ok -or !$stamp.signerAtTime.ok -or $stamp.tsa.eku -notcontains $ts -or $when -gt [datetime]::UtcNow){$r.errors+="timestamp policy $role"}
  }
 }
 if($f.timestamps.Count -ne 1){$r.errors+="timestamp count $role"}
 return $f
}
function CmsOf([byte[]]$data) {
 $cms=[Security.Cryptography.Pkcs.SignedCms]::new()
 $cms.Decode($data);Need ($cms.SignerInfos.Count -eq 1) 'signer count'
 return $cms
}
function EntryBytes($z,$name,$bound) {
 $list=@($z.Entries | Where-Object {$_.FullName -eq $name})
 Need ($list.Count -eq 1 -and $list[0].FullName -ceq $name -and $list[0].Length -le $bound) 'zip entry'
 $stream=$list[0].Open()
 try { $bytes=[byte[]]::new($list[0].Length);$stream.ReadExactly($bytes,0,$bytes.Length);Need ($stream.ReadByte() -eq -1) 'zip limit';return ,$bytes }
 finally {$stream.Dispose()}
}
function LoaderFacts($z,$item) {
 $e=$expected.loader
 $buf=EntryBytes $z $e.member $e.size
 $item.loader=@{entry=$e.member;sha256=(HashBytes $buf);size=$buf.Length}
 Need ($item.loader.sha256 -ceq $e.sha256 -and $buf.Length -eq $e.size) 'loader bytes'
 $pe=[BitConverter]::ToInt32($buf,60)
 Need ([BitConverter]::ToUInt32($buf,$pe) -eq 17744 -and [BitConverter]::ToUInt16($buf,$pe+4) -eq 34404 -and [BitConverter]::ToUInt16($buf,$pe+24) -eq 523) 'AMD64 PE32+'
 $item.loader.arch='AMD64'
 $file='WebView2Loader.dll'
 [IO.File]::WriteAllBytes((Join-Path $PWD $file),$buf)
 if ($r.tools.ContainsKey('signTool')) { Observe $st @('verify','/pa','/all','/v','/tw',$file) }
 $pos=[BitConverter]::ToUInt32($buf,$pe+24+112+32)
 $end=$pos+[BitConverter]::ToUInt32($buf,$pe+24+112+36)
 Need ($pos -gt 0 -and $end -le $buf.Length) 'certificate table'
 $item.loader.signatures=@()
 while($pos -lt $end){
  $len=[BitConverter]::ToUInt32($buf,$pos)
  Need ($len -gt 8 -and $pos+$len -le $end -and [BitConverter]::ToUInt16($buf,$pos+6) -eq 2) 'WIN_CERTIFICATE'
  $ac=CmsOf ($buf[($pos+8)..($pos+$len-1)])
  if ($ac.SignerInfos[0].UnsignedAttributes.Oid.Value -contains '1.3.6.1.4.1.311.2.4.1') { $r.errors+='nested signature review required' }
  $item.loader.signatures+=SignerFacts $ac.SignerInfos[0] $ac.Certificates 'authenticode'
  $pos+=($len+7) -band (-8)
 }
 Need ($pos -eq $end -and $item.loader.signatures.Count -gt 0) 'signature alignment'
}
try {
 $env:NUGET_CERT_REVOCATION_MODE='online'
 $env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
 $env:DOTNET_NOLOGO='1'
 $dot=Join-Path $env:ProgramFiles 'dotnet\dotnet.exe'
 $st=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe'
 $r.tools.pwsh=Tool (Join-Path $PSHOME 'pwsh.exe')
 $r.tools.dotnet=Tool $dot
 $r.tools.pkcs=Tool ([Security.Cryptography.Pkcs.SignedCms].Assembly.Location)
 Observe $dot @('--version')
 $ver=$r.commands[-1].raw[-1].Trim()
 Need ($ver -match '^\d+\.\d+\.\d+$') 'SDK version'
 $r.tools.nuget=Tool (Join-Path $env:ProgramFiles "dotnet\sdk\$ver\NuGet.Packaging.dll")
 $cmdLib=(Join-Path $env:ProgramFiles "dotnet\sdk\$ver\NuGet.CommandLine.XPlat.dll")
 if(Test-Path -LiteralPath $cmdLib){$r.tools.nugetCommand=Tool $cmdLib}else{$r.errors+='NuGet command assembly identity missing'}
 if(Test-Path -LiteralPath $st){$r.tools.signTool=Tool $st}else{$r.errors+='SignTool unavailable'}
 $handler=[Net.Http.HttpClientHandler]::new()
 $handler.AllowAutoRedirect=$false
 $handler.CheckCertificateRevocationList=$true
 $http=[Net.Http.HttpClient]::new($handler)
 $http.MaxResponseContentBufferSize=25165824
 foreach($x in $expected.packages) {
  $item=[ordered]@{id=$x.id;version=$x.version;url=$x.url;utc=(UtcNow)}
  $r.packages+=$item
  try {
   $file="$($x.id).$($x.version).nupkg"
   Need ($x.url -ceq ('https://api.nuget.org/v3-flatcontainer/'+$x.id.ToLowerInvariant()+'/'+$x.version+'/'+$file.ToLowerInvariant())) 'source'
   $b=$http.GetByteArrayAsync($x.url).GetAwaiter().GetResult()
   $item.size=$b.Length;$item.sha256=HashBytes $b
   Need ($item.sha256 -ceq $x.sha256 -and $item.size -eq $x.size) 'archive mismatch'
   $item.match=$true
   [IO.File]::WriteAllBytes((Join-Path $PWD $file),$b)
   Observe $dot @('nuget','verify',$file,'--all','--verbosity','detailed')
   $z=[IO.Compression.ZipFile]::OpenRead((Join-Path $PWD $file))
   try {
    $spec=EntryBytes $z ($x.id+'.nuspec') 262144
    $doc=[xml]::new();$doc.XmlResolver=$null
    $doc.Load([IO.MemoryStream]::new($spec))
    Need ($doc.package.metadata.id -ceq $x.id -and $doc.package.metadata.version -ceq $x.version) 'nuspec'
    $item.nuspecMatch=$true
    if($x.id -ceq 'Microsoft.Web.WebView2') {
     try { LoaderFacts $z $item } catch { $r.errors+="loader line $($_.InvocationInfo.ScriptLineNumber) $($_.Exception.Message)" }
    }
    $cms=CmsOf (EntryBytes $z '.signature.p7s' 524288)
    $cms.CheckSignature($true)
    $si=$cms.SignerInfos[0]
    Need ($si.CounterSignerInfos.Count -eq 1) 'repository count'
    $repo=$si.CounterSignerInfos[0];$repo.CheckSignature($true)
    $item.signedContent=[Text.Encoding]::UTF8.GetString($cms.ContentInfo.Content)
    $item.author=SignerFacts $si $cms.Certificates 'author'
    $item.repository=SignerFacts $repo $cms.Certificates 'repository'
   } finally {$z.Dispose()}
  } catch {$r.errors+="$($x.id) line $($_.InvocationInfo.ScriptLineNumber) $($_.Exception.Message)"}
 }
 $http.Dispose()
 if(!$r.errors.Count -and $r.packages.Count -eq 2 -and $r.commands.Count -eq 4){$r.outcome='COLLECTED_REVIEW_REQUIRED'}
} catch {$r.errors+="preflight line $($_.InvocationInfo.ScriptLineNumber) $($_.Exception.Message)"}
finally {
 $r.finished=UtcNow
 $r | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath receipt.json -Encoding utf8NoBOM
}
if($r.errors.Count){exit 1}
exit 0
