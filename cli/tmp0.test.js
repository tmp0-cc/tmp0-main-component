import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { statSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('./tmp0.js', import.meta.url));

// Runs the CLI against a local server and returns its exit code and the first request, if any
async function run(...args) {
    let request = null;
    const server = createServer(async (req, res) => {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        request ??= { url: req.url, body: Buffer.concat(chunks).toString() };
        res.writeHead(400).end('{}');
    }).listen(0, '127.0.0.1');
    await once(server, 'listening');
    const cli = spawn(process.execPath, [CLI, ...args, '--host', `http://127.0.0.1:${server.address().port}`],
        { stdio: 'ignore' });
    const [code] = await once(cli, 'exit');
    server.close();
    return { code, request };
}

for (const args of [['upload', CLI, '-e'], ['upload', CLI, '-p', ''], ['paste', 'secret', '-e'], ['paste', 'secret', '-p', '']]) {
    test(`${args[0]} ${args.slice(2).join(' ')} without a password sends nothing`, async () => {
        const { code, request } = await run(...args);
        assert.equal(code, 1);
        assert.equal(request, null);
    });
}

for (const flags of [['-p', 'pw'], ['-e', '-p', 'pw']]) {
    test(`paste ${flags.join(' ')} sends ciphertext only`, async () => {
        const { request } = await run('paste', 'secret', ...flags);
        assert.match(request.url, /clientEncrypted=true/);
        assert.equal(Buffer.from(request.body, 'base64').subarray(0, 4).toString('latin1'), 'E2E\x01');
    });
}

test('upload -p pw announces the encrypted size', async () => {
    const { request } = await run('upload', CLI, '-p', 'pw');
    assert.equal(request.url, '/api/v2/upload/init');
    // Header 4, salt 16, IV 12 and GCM tag 16 on top of the file
    assert.equal(new URLSearchParams(request.body).get('fileSize'), String(statSync(CLI).size + 48));
});
