# Run in the dedicated PowerShell session used for preflight and approved acceptance.
# Process-local settings only. Repeated invocation preserves existing fixture secrets.
$repoRoot = Split-Path $PSScriptRoot
$revision = git -C $repoRoot rev-parse HEAD
if ($LASTEXITCODE) { throw 'Cannot determine candidate revision' }
if (!$env:ONUS_ACCEPTANCE_PROJECT) {
    $env:ONUS_ACCEPTANCE_PROJECT = 'onus-acceptance-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
}
if (!$env:ONUS_ACCEPTANCE_EMAIL) {
    $env:ONUS_ACCEPTANCE_EMAIL = 'operator-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '@fixture.example'
}
foreach ($key in 'ADMIN_PASSWORD','DB_PASSWORD','REDIS_PASSWORD','SIGNING_KEY') {
    $name = 'ONUS_ACCEPTANCE_' + $key
    if (![Environment]::GetEnvironmentVariable($name,'Process')) {
        $value = python -c 'import secrets; print(secrets.token_hex(32))'
        if ($LASTEXITCODE -or $value -notmatch '^[a-f0-9]{64}$') { throw 'Fixture generation failed' }
        [Environment]::SetEnvironmentVariable($name,$value,'Process')
    }
}
$env:ONUS_ACCEPTANCE_PG_IMAGE = 'postgres@sha256:81e77a4833487b8132fe4b00bedd39dc3f74b8641e387f19312a48f7de218c2e'
$env:ONUS_ACCEPTANCE_REDIS_IMAGE = 'redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe'
$env:ONUS_ACCEPTANCE_LAB_IMAGE = 'bkimminich/juice-shop@sha256:877fc77b12d72b42e486eb09b6b1711cc56514306d92006b284e7e7cf076a809'
$env:ONUS_ACCEPTANCE_MAIL_IMAGE = 'axllent/mailpit@sha256:5040a9c533087d25dcb8f2ac748f45c9be5f7bc1d9fe5b860afb9597a2471d57'
$env:ONUS_PYTHON_BASE = 'python@sha256:b701198cb708b68d9413ca67d6311bd97c9389a2c5fe4da0511fc652642366cd'
$env:ONUS_NODE_BASE = 'node@sha256:afdf98210b07b586eb71fa22ba2e432e058e4cd1304d31ed60888755b8c865fb'
Write-Output "Prepared private session for $env:ONUS_ACCEPTANCE_PROJECT at $revision"
