import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, readdirSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('./tmp0.js', import.meta.url));

const ID = 'AbC123xyz456';

// Runs the CLI in its own directory against a local server that knows the given routes and
// answers 400 to the rest. Returns the exit code, stdout and every request.
async function run(args, routes = {}, cwd = mkdtempSync(join(tmpdir(), 'tmp0-test-'))) {
    const requests = [];
    const server = createServer(async (req, res) => {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        requests.push({ url: req.url, type: req.headers['content-type'], body: Buffer.concat(chunks).toString() });
        const answer = routes[req.url.split('?')[0]];
        res.writeHead(answer ? 200 : 400).end(answer ?? '{}');
    }).listen(0, '127.0.0.1');
    await once(server, 'listening');
    const cli = spawn(process.execPath, [CLI, ...args, '--host', `http://127.0.0.1:${server.address().port}`],
        { cwd, stdio: ['ignore', 'pipe', 'ignore'] });
    const stdout = [];
    cli.stdout.on('data', (chunk) => stdout.push(chunk));
    const [code] = await once(cli, 'close');
    server.close();
    return { code, requests, stdout: Buffer.concat(stdout).toString(), cwd };
}

for (const args of [['upload', CLI, '-e'], ['upload', CLI, '-p', ''], ['paste', 'secret', '-e'], ['paste', 'secret', '-p', '']]) {
    test(`${args[0]} ${args.slice(2).join(' ')} without a password sends nothing`, async () => {
        const { code, requests } = await run(args);
        assert.equal(code, 1);
        assert.deepEqual(requests, []);
    });
}

for (const flags of [['-p', 'pw'], ['-e', '-p', 'pw']]) {
    test(`paste ${flags.join(' ')} sends ciphertext only`, async () => {
        const { requests: [request] } = await run(['paste', 'secret', ...flags]);
        assert.match(request.url, /clientEncrypted=true/);
        assert.equal(Buffer.from(request.body, 'base64').subarray(0, 4).toString('latin1'), 'E2E\x01');
    });
}

test('upload -p pw announces the encrypted size', async () => {
    const { requests: [request] } = await run(['upload', CLI, '-p', 'pw']);
    assert.equal(request.url, '/api/v2/upload/init');
    // Header 4, salt 16, IV 12 and GCM tag 16 on top of the file
    assert.equal(new URLSearchParams(request.body).get('fileSize'), String(statSync(CLI).size + 48));
});

// "secret" encrypted by the CLI itself
const { requests: [encrypted] } = await run(['paste', 'secret', '-p', 'pw']);
const INFO = JSON.stringify({ available: true, clientEncrypted: true });

for (const [command, info, content, data] of [
    ['download', `/api/file/${ID}/info`, `/api/file/${ID}/download`, Buffer.from(encrypted.body, 'base64')],
    ['paste-get', `/api/snippet/${ID}/info`, `/api/snippet/${ID}/raw`, encrypted.body]
]) {
    test(`${command} without the password leaves an encrypted upload on the server`, async () => {
        const { code, requests } = await run([command, ID], { [info]: INFO, [content]: data });
        assert.equal(code, 1);
        assert.deepEqual(requests.map((r) => r.url), [info]);
    });

    test(`${command} keeps the ciphertext after a wrong password and retries from it`, async () => {
        const wrong = await run([command, ID, '-p', 'wrong'], { [info]: INFO, [content]: data });
        assert.equal(wrong.code, 1);
        assert.deepEqual(readdirSync(wrong.cwd), [`${ID}.e2e`]);

        // The server no longer has it, and an output that cannot be written does not lose it either
        const unwritable = await run([command, ID, '-p', 'pw', '-o', 'missing/out'], {}, wrong.cwd);
        assert.equal(unwritable.code, 1);
        assert.deepEqual(readdirSync(wrong.cwd), [`${ID}.e2e`]);

        const right = await run([command, ID, '-p', 'pw'], {}, wrong.cwd);
        assert.equal(right.code, 0);
        assert.equal(right.stdout.trim(), 'secret');
        assert.deepEqual(right.requests, []);
        assert.deepEqual(readdirSync(wrong.cwd), []);
    });
}

test('download sends the server password as a form field', async () => {
    const { stdout, requests } = await run(['download', ID, '-s', 'p&w'],
        { [`/api/file/${ID}/info`]: '{"available":true}', [`/api/file/${ID}/download`]: 'plain' });
    assert.equal(stdout, 'plain');
    assert.match(requests[1].type, /^application\/x-www-form-urlencoded/);
    assert.equal(new URLSearchParams(requests[1].body).get('password'), 'p&w');
});
