import type { ChildProcessWithoutNullStreams, SpawnOptionsWithoutStdio } from 'node:child_process';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import type { Server, Socket } from 'node:net';
import { createServer } from 'node:net';

const MAX_WORKER_LINE_BYTES = 64 * 1024;

export type WindowsDpapiWorkerOperation = 'set' | 'get' | 'delete';

export type WindowsDpapiWorkerResult = {
  found: boolean;
  value: string | null;
};

type WindowsDpapiWorkerRequest = {
  i: string;
  o: WindowsDpapiWorkerOperation;
  p: string;
  s?: string;
};

type WindowsDpapiWorkerResponse = {
  f?: boolean;
  i?: string;
  o?: boolean;
  t?: string;
  v?: string;
};

type SpawnWindowsDpapiWorker = (
  command: string,
  args: readonly string[],
  options: SpawnOptionsWithoutStdio & {
    stdio: ['pipe', 'pipe', 'pipe'];
  },
) => ChildProcessWithoutNullStreams;

const WINDOWS_DPAPI_WORKER_SCRIPT = `
using namespace System
using namespace System.IO
using namespace System.IO.Pipes
using namespace System.Runtime.InteropServices
using namespace System.Text

$ErrorActionPreference = 'Stop'
function R([hashtable]$b) { $writer.WriteLine(($b | ConvertTo-Json -Compress)) }
function D([string]$v) { [Encoding]::UTF8.GetString([Convert]::FromBase64String($v)) }

$pipe = [NamedPipeClientStream]::new('.', $env:OD_BYOK_DPAPI_PIPE_NAME, [PipeDirection]::InOut, [PipeOptions]::None)
$pipe.Connect()
$reader = [StreamReader]::new($pipe, [Encoding]::UTF8, $false, 1024, $true)
$writer = [StreamWriter]::new($pipe, [UTF8Encoding]::new($false), 1024, $true)
$writer.AutoFlush = $true

try {
  [void][System.Reflection.Assembly]::LoadFrom(
    [Path]::Combine(
      [RuntimeEnvironment]::GetRuntimeDirectory(),
      'System.Security.dll'
    )
  )
  $scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser
  function P([byte[]]$v) { [System.Security.Cryptography.ProtectedData]::Protect($v, $null, $scope) }
  function U([byte[]]$v) { [System.Security.Cryptography.ProtectedData]::Unprotect($v, $null, $scope) }
  $probe = [Encoding]::UTF8.GetBytes('open-design-dpapi-probe')
  if ([Encoding]::UTF8.GetString((U (P $probe))) -ne 'open-design-dpapi-probe') {
    throw 'DPAPI probe failed'
  }
  R @{ t = 'ready'; o = $true }
} catch {
  R @{ t = 'ready'; o = $false }
  exit 1
}

while (($line = $reader.ReadLine()) -ne $null) {
  $id = ''
  try {
    $r = $line | ConvertFrom-Json
    $id = [string]$r.i
    $op = [string]$r.o
    $secretPath = D ([string]$r.p)

    if ($op -eq 'set') {
      $secret = D ([string]$r.s)
      if ([string]::IsNullOrWhiteSpace($secret)) {
        throw 'Secret must not be empty'
      }
      $cipher = P ([Encoding]::UTF8.GetBytes($secret))
      [Directory]::CreateDirectory([Path]::GetDirectoryName($secretPath)) | Out-Null
      $temporaryPath = "$secretPath.$([Guid]::NewGuid().ToString('N')).tmp"
      try {
        [File]::WriteAllBytes($temporaryPath, $cipher)
        Move-Item -LiteralPath $temporaryPath -Destination $secretPath -Force
      } finally {
        if (Test-Path -LiteralPath $temporaryPath) {
          Remove-Item -LiteralPath $temporaryPath -Force
        }
      }
      R @{ i = $id; o = $true; f = $true }
      continue
    }

    if ($op -eq 'get') {
      if (-not (Test-Path -LiteralPath $secretPath -PathType Leaf)) {
        R @{ i = $id; o = $true; f = $false }
        continue
      }
      $plain = U ([File]::ReadAllBytes($secretPath))
      R @{
        i = $id
        o = $true
        f = $true
        v = [Convert]::ToBase64String($plain)
      }
      continue
    }

    if ($op -eq 'delete') {
      if (-not (Test-Path -LiteralPath $secretPath -PathType Leaf)) {
        R @{ i = $id; o = $true; f = $false }
        continue
      }
      Remove-Item -LiteralPath $secretPath -Force
      R @{ i = $id; o = $true; f = $true }
      continue
    }

    throw 'Unsupported DPAPI operation'
  } catch {
    R @{ i = $id; o = $false }
  }
}
`;

const WINDOWS_DPAPI_WORKER_ENCODED_SCRIPT = Buffer.from(
  WINDOWS_DPAPI_WORKER_SCRIPT,
  'utf16le',
).toString('base64');

export class WindowsDpapiWorker {
  private readonly readyPromise: Promise<void>;
  private resolveReady: (() => void) | null = null;
  private rejectReady: ((error: Error) => void) | null = null;
  private inputBuffer = '';
  private nextRequestId = 0;
  private operationQueue: Promise<void> = Promise.resolve();
  private pending: {
    id: string;
    reject(error: Error): void;
    resolve(response: WindowsDpapiWorkerResponse): void;
  } | null = null;
  private closed = false;

  private constructor(
    private readonly child: ChildProcessWithoutNullStreams,
    private readonly pipe: Socket,
  ) {
    this.readyPromise = new Promise<void>((resolve, reject) => {
      this.resolveReady = resolve;
      this.rejectReady = reject;
    });
    this.pipe.on('data', (chunk: Buffer) => this.acceptInput(chunk));
    this.pipe.on('error', () => this.fail());
    this.pipe.on('close', () => this.fail());
    this.child.stdout.resume();
    this.child.stderr.resume();
    this.child.on('error', () => this.fail());
    this.child.on('close', () => this.fail());
  }

  static async create(
    spawnWorker: SpawnWindowsDpapiWorker = spawn,
  ): Promise<WindowsDpapiWorker> {
    const pipeName = `open-design-dpapi-${process.pid}-${randomUUID()}`;
    const server = createServer();
    await listen(server, `\\\\.\\pipe\\${pipeName}`);
    const connection = waitForConnection(server);
    const child = spawnWorker(
      'powershell.exe',
      [
        '-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-EncodedCommand',
        WINDOWS_DPAPI_WORKER_ENCODED_SCRIPT,
      ],
      {
        env: {
          ...process.env,
          OD_BYOK_DPAPI_PIPE_NAME: pipeName,
        },
        stdio: ['pipe', 'pipe', 'pipe'],
        windowsHide: true,
      },
    );
    child.stdin.end();
    try {
      const pipe = await Promise.race([
        connection,
        childFailure(child),
      ]);
      server.close();
      return new WindowsDpapiWorker(child, pipe);
    } catch (error) {
      server.close();
      if (!child.killed) child.kill();
      throw error;
    }
  }

  ready(): Promise<void> {
    return this.readyPromise;
  }

  run(
    operation: WindowsDpapiWorkerOperation,
    secretPath: string,
    secret?: string,
  ): Promise<WindowsDpapiWorkerResult> {
    const result = this.operationQueue.then(
      () => this.runUnlocked(operation, secretPath, secret),
      () => this.runUnlocked(operation, secretPath, secret),
    );
    this.operationQueue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  private async runUnlocked(
    operation: WindowsDpapiWorkerOperation,
    secretPath: string,
    secret?: string,
  ): Promise<WindowsDpapiWorkerResult> {
    await this.readyPromise;
    if (this.closed || this.pending) throw secureCredentialCommandError();
    const id = String(++this.nextRequestId);
    const request: WindowsDpapiWorkerRequest = {
      i: id,
      o: operation,
      p: Buffer.from(secretPath, 'utf8').toString('base64'),
      ...(secret === undefined
        ? {}
        : { s: Buffer.from(secret, 'utf8').toString('base64') }),
    };
    const response = await new Promise<WindowsDpapiWorkerResponse>((resolve, reject) => {
      this.pending = { id, reject, resolve };
      this.pipe.write(`${JSON.stringify(request)}\n`, 'utf8', (error) => {
        if (error) this.fail();
      });
    });
    if (response.o !== true || response.i !== id) {
      throw secureCredentialCommandError();
    }
    if (operation === 'get' && response.f === true) {
      if (typeof response.v !== 'string') throw secureCredentialCommandError();
      const value = Buffer.from(response.v, 'base64');
      if (value.byteLength > MAX_WORKER_LINE_BYTES) throw secureCredentialCommandError();
      return { found: true, value: value.toString('utf8') };
    }
    return {
      found: response.f === true,
      value: null,
    };
  }

  private acceptInput(chunk: Buffer): void {
    if (this.closed) return;
    this.inputBuffer += chunk.toString('utf8');
    if (Buffer.byteLength(this.inputBuffer, 'utf8') > MAX_WORKER_LINE_BYTES) {
      this.fail();
      return;
    }
    let newlineIndex = this.inputBuffer.indexOf('\n');
    while (newlineIndex >= 0) {
      const line = this.inputBuffer.slice(0, newlineIndex).trim();
      this.inputBuffer = this.inputBuffer.slice(newlineIndex + 1);
      if (line) this.acceptLine(line);
      if (this.closed) return;
      newlineIndex = this.inputBuffer.indexOf('\n');
    }
  }

  private acceptLine(line: string): void {
    let response: WindowsDpapiWorkerResponse;
    try {
      response = JSON.parse(line) as WindowsDpapiWorkerResponse;
    } catch {
      this.fail();
      return;
    }
    if (response.t === 'ready') {
      if (response.o === true && this.resolveReady) {
        this.resolveReady();
        this.resolveReady = null;
        this.rejectReady = null;
        return;
      }
      this.fail();
      return;
    }
    if (!this.pending || response.i !== this.pending.id) {
      this.fail();
      return;
    }
    const pending = this.pending;
    this.pending = null;
    pending.resolve(response);
  }

  private fail(): void {
    if (this.closed) return;
    this.closed = true;
    const error = secureCredentialCommandError();
    this.rejectReady?.(error);
    this.resolveReady = null;
    this.rejectReady = null;
    this.pending?.reject(error);
    this.pending = null;
    this.pipe.destroy();
    if (!this.child.killed) this.child.kill();
  }
}

function listen(server: Server, path: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error) => reject(error);
    server.once('error', onError);
    server.listen(path, () => {
      server.off('error', onError);
      resolve();
    });
  });
}

function waitForConnection(server: Server): Promise<Socket> {
  return new Promise((resolve, reject) => {
    server.once('connection', resolve);
    server.once('error', reject);
  });
}

function childFailure(child: ChildProcessWithoutNullStreams): Promise<never> {
  return new Promise((_, reject) => {
    child.once('error', () => reject(secureCredentialCommandError()));
    child.once('close', () => reject(secureCredentialCommandError()));
  });
}

function secureCredentialCommandError(): Error {
  return new Error('Secure credential backend command failed.');
}
