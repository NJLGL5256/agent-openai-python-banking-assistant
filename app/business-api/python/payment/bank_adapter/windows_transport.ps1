#requires -Version 5.1
# Private child transport. Request envelope arrives on stdin, never token arguments.
# The bearer token is read from the existing protected broker file; keys stay in CNG.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
try {
    Add-Type -AssemblyName System.Net.Http
    $q = [Console]::In.ReadToEnd() | ConvertFrom-Json
    if ($q.method -notin @('GET', 'POST')) { throw 'METHOD_NOT_ALLOWED' }
    $uri = [uri]$q.url
    if ($uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Fragment) { throw 'HTTPS_REQUIRED' }
    if ($q.thumbprint -notmatch '^[0-9a-fA-F]{40}$') { throw 'CERTIFICATE_REFERENCE_INVALID' }
    if ((Get-FileHash -LiteralPath $q.token_file -Algorithm SHA256).Hash.ToLowerInvariant() -ne $q.token_file_sha256) {
        throw 'TOKEN_BROKER_FILE_CHANGED'
    }
    $token = Get-Content -LiteralPath $q.token_file -Raw -Encoding UTF8 | ConvertFrom-Json
    if ([string]::IsNullOrWhiteSpace($token.access_token) -or $token.access_token -match '\s') {
        throw 'TOKEN_INVALID'
    }
    $cert = Get-Item -LiteralPath ('Cert:\CurrentUser\My\' + $q.thumbprint)
    $now = Get-Date
    if (-not $cert.HasPrivateKey -or $cert.NotBefore -gt $now -or $cert.NotAfter -le $now) {
        throw 'CLIENT_CERTIFICATE_UNAVAILABLE'
    }
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $handler.CheckCertificateRevocationList = $true
    [void]$handler.ClientCertificates.Add($cert)
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(30)
    $client.MaxResponseContentBufferSize = 4194304
    $message = New-Object System.Net.Http.HttpRequestMessage
    $message.Method = New-Object System.Net.Http.HttpMethod($q.method)
    $message.RequestUri = $uri
    $message.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue('Bearer', $token.access_token)
    if ($null -ne $q.body) {
        $message.Content = New-Object System.Net.Http.StringContent($q.body, [Text.Encoding]::UTF8, 'application/json')
    }
    foreach ($p in $q.headers.PSObject.Properties) {
        if ($p.Name -ieq 'Content-Type') { continue }
        if ($p.Name -imatch '^(Authorization|Host|Content-Length)$') { throw 'RESERVED_HEADER' }
        if (-not $message.Headers.TryAddWithoutValidation($p.Name, [string]$p.Value)) { throw 'HEADER_INVALID' }
    }
    try {
        $response = $client.SendAsync($message).GetAwaiter().GetResult()
        try {
            $bytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
            if ($bytes.Length -gt 4194304) { throw 'RESPONSE_TOO_LARGE' }
            [pscustomobject]@{status=[int]$response.StatusCode;body_base64=[Convert]::ToBase64String($bytes)} | ConvertTo-Json -Compress
        } finally { if ($null -ne $response) { $response.Dispose() } }
    } finally { $message.Dispose(); $client.Dispose(); $handler.Dispose() }
} catch {
    # Do not print exception text: HTTP exceptions can include sensitive details.
    [Console]::Error.WriteLine('BANK_TRANSPORT_FAILED')
    exit 1
}
