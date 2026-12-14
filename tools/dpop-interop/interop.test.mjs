import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import tls from 'node:tls';
import { chromium } from 'playwright';
import {
  Client, DpopSession, StreamableHTTPClientTransport, discoverOAuthServerInfo,
  exchangeAuthorization, startAuthorization, withDpop,
} from '@modelcontextprotocol/client';

const host = '127.0.0.1';
const clientInformation = { client_id: 'mcp-test', token_endpoint_auth_method: 'none' };
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8' }).trim();

async function listen(server) {
  server.listen(0, host);
  await once(server, 'listening');
  return server.address().port;
}

async function ready(url, { timeout = 60_000, check } = {}) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    check?.();
    const response = await fetch(url, { signal: AbortSignal.timeout(3000) }).catch(() => null);
    if (response?.ok) return response.json();
    await response?.body?.cancel();
    await sleep(500);
  }
  throw new Error('Timed out waiting for ' + url);
}

async function keycloak(t, tmp, redirectUrl, password) {
  const realm = {
    realm: 'interop', enabled: true, sslRequired: 'none',
    users: [{
      username: 'test-user', enabled: true, email: 'test@example.org', emailVerified: true,
      firstName: 'Interop', lastName: 'Test',
      credentials: [{ type: 'password', value: password, temporary: false }],
    }],
    clients: [{
      clientId: clientInformation.client_id, publicClient: true, standardFlowEnabled: true,
      redirectUris: [redirectUrl], attributes: { 'pkce.code.challenge.method': 'S256' },
      protocolMappers: [{
        name: 'audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
        config: { 'included.custom.audience': 'mcp_proxy', 'access.token.claim': 'true' },
      }],
    }],
  };
  const path = join(tmp, 'interop-realm.json');
  writeFileSync(path, JSON.stringify(realm), { mode: 0o644 });
  const id = docker('run', '-d', '-e', 'JAVA_OPTS_APPEND=-XX:ActiveProcessorCount=4', '-p', host + '::8080',
    '-v', path + ':/opt/keycloak/data/import/interop-realm.json:ro',
    'quay.io/keycloak/keycloak:26.7.5',
    'start-dev', '--import-realm');
  t.after(() => docker('rm', '--force', '--volumes', id));
  const issuer = 'http://' + docker('port', id, '8080/tcp') + '/realms/interop';
  return ready(issuer + '/.well-known/openid-configuration', { timeout: 480_000 });
}

async function login(browser, metadata, redirectUrl, password, dpop) {
  const state = randomUUID();
  const { authorizationUrl, codeVerifier } = await startAuthorization(metadata.issuer, {
    metadata, clientInformation, redirectUrl, scope: 'openid', state,
  });
  const page = await browser.newPage();
  try {
    await page.goto(authorizationUrl.href);
    await page.locator('#username').fill('test-user');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    await page.waitForURL(redirectUrl + '?*');
    const params = new URL(page.url()).searchParams;
    assert.equal(params.get('state'), state);
    assert.ok(params.has('code'));
    const tokens = await exchangeAuthorization(metadata.issuer, {
      metadata, clientInformation, codeVerifier, redirectUri: redirectUrl, dpop,
      authorizationCode: params.get('code'), iss: params.get('iss') ?? undefined,
    });
    assert.equal(tokens.token_type.toLowerCase(), dpop ? 'dpop' : 'bearer');
    const claims = JSON.parse(Buffer.from(tokens.access_token.split('.')[1], 'base64url'));
    assert.equal(claims.cnf?.jkt, dpop?.thumbprint);
    return tokens.access_token;
  } finally {
    await page.close();
  }
}

function certificate(tmp) {
  const key = join(tmp, 'key.pem');
  const cert = join(tmp, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:' + host,
    '-keyout', key, '-out', cert], { stdio: 'ignore' });
  tls.setDefaultCACertificates([...tls.getCACertificates(), readFileSync(cert, 'utf8')]);
  return { key: readFileSync(key), cert: readFileSync(cert) };
}

async function gateway(t, metadata, httpsOptions, requireDpop) {
  const reservation = http.createServer();
  const port = await listen(reservation);
  const proxy = https.createServer(httpsOptions, (req, res) => {
    const upstream = http.request({
      hostname: host, port, path: req.url, method: req.method,
      headers: { ...req.headers, 'x-forwarded-proto': 'https' },
    }, reply => {
      res.writeHead(reply.statusCode, reply.headers);
      reply.pipe(res);
    });
    upstream.on('error', () => res.writeHead(502).end());
    res.on('close', () => upstream.destroy());
    req.pipe(upstream);
  });
  const origin = 'https://' + host + ':' + await listen(proxy);
  t.after(() => { proxy.close(); proxy.closeAllConnections(); });
  const url = new URL('/mcp', origin);
  const config = {
    config: {
      adminAddr: 'off', statsAddr: 'off', readinessAddr: 'off',
      oauthTrustedProxies: requireDpop === undefined ? undefined : [host + '/32'],
    },
    gateways: { default: { port, bindAddress: host } },
    mcp: {
      targets: [{ name: 'everything', stdio: {
        cmd: process.execPath,
        args: [resolve('node_modules/@modelcontextprotocol/server-everything/dist/index.js'), 'stdio'],
      } }],
      policies: { mcpAuthentication: {
        mode: 'strict', issuer: metadata.issuer, audiences: ['mcp_proxy'],
        jwks: { url: metadata.jwks_uri }, provider: { keycloak: {} },
        resourceMetadata: { resource: url.href },
        jwtValidationOptions: requireDpop === undefined ? undefined : { requireDpop },
      } },
    },
  };
  await new Promise(done => reservation.close(done));
  const child = spawn(process.env.AGENTGATEWAY_BIN ?? 'agentgateway', ['-c', JSON.stringify(config)],
    { env: { ...process.env, WORKER_THREADS: '2', RUST_LOG: 'warn' } });
  let logs = '';
  for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => { logs += chunk; });
  await once(child, 'spawn');
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill();
      await once(child, 'exit');
    }
  });
  const discovery = origin + '/.well-known/oauth-protected-resource/mcp';
  const resource = await ready(discovery, {
    check: () => assert.equal(child.exitCode, null, logs.slice(-1500)),
  });
  assert.deepEqual(resource.authorization_servers, [url.href]);
  const info = await discoverOAuthServerInfo(url);
  assert.equal(info.authorizationServerUrl.toString(), url.href);
  assert.equal(info.authorizationServerMetadata.issuer, url.href);
  assert.equal(info.authorizationServerMetadata.token_endpoint, metadata.token_endpoint);
  assert.equal(info.authorizationServerMetadata.registration_endpoint,
    origin + '/.well-known/oauth-authorization-server/mcp/client-registration');
  return url;
}

async function listTools(url, token, session) {
  const client = new Client({ name: 'agentgateway-interop', version: '1' });
  const options = session ? { fetch: withDpop(session, () => token)(fetch) }
    : { requestInit: { headers: { Authorization: 'Bearer ' + token } } };
  const transport = new StreamableHTTPClientTransport(url, options);
  try {
    await client.connect(transport);
    const { tools } = await client.listTools();
    assert.ok(tools.some(tool => tool.name.endsWith('echo')));
  } finally {
    await client.close();
  }
}

test('Keycloak PKCE and MCP via a TLS-terminating reverse proxy', async t => {
  const tmp = mkdtempSync(join(tmpdir(), 'dpop-'));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));
  const callback = http.createServer((_, res) => res.end('OK'));
  const redirectUrl = 'http://' + host + ':' + await listen(callback) + '/callback';
  t.after(() => { callback.close(); });
  const password = randomUUID();
  const metadata = await keycloak(t, tmp, redirectUrl, password);
  const browser = await chromium.launch();
  t.after(() => browser.close());
  const session = await DpopSession.create({ alg: 'ES256' });
  const bearer = await login(browser, metadata, redirectUrl, password);
  const bound = await login(browser, metadata, redirectUrl, password, session);
  const httpsOptions = certificate(tmp);
  t.diagnostic('Keycloak issued both token types');
  await t.test('legacy configuration preserves HTTPS discovery and Bearer access', async t => {
    const url = await gateway(t, metadata, httpsOptions);
    await listTools(url, bearer);
  });
  await t.test('optional DPoP accepts both clients', async t => {
    const url = await gateway(t, metadata, httpsOptions, false);
    await listTools(url, bearer);
    await listTools(url, bound, session);
  });
  await t.test('required DPoP accepts bound tokens and challenges Bearer clients', async t => {
    const url = await gateway(t, metadata, httpsOptions, true);
    await listTools(url, bound, session);
    const response = await fetch(url, { headers: { Authorization: 'Bearer ' + bearer, Accept: 'text/event-stream' } });
    assert.equal(response.status, 401);
    assert.match(response.headers.get('www-authenticate'), /^DPoP /);
    await response.body?.cancel();
  });
});
