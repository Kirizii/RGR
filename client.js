const net = require('net');
const crypto = require('crypto');
const readline = require('readline');

const PORT = 4000;
const HOST = '127.0.0.1';

function deriveSessionKey(clientRandom, serverRandom, premasterSecret) {
    const salt = Buffer.concat([clientRandom, serverRandom]);
    return Buffer.from(
        crypto.hkdfSync('sha256', premasterSecret, salt, Buffer.from('tls-sim-session-key'), 32)
    );
}

function encryptMessage(key, plaintext) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
        iv: iv.toString('base64'),
        ciphertext: encrypted.toString('base64'),
        tag: tag.toString('base64')
    };
}

function decryptMessage(key, payload) {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(payload.iv, 'base64'));
    decipher.setAuthTag(Buffer.from(payload.tag, 'base64'));
    const decrypted = Buffer.concat([
        decipher.update(Buffer.from(payload.ciphertext, 'base64')),
        decipher.final()
    ]);
    return decrypted.toString('utf8');
}

const socket = net.createConnection({ port: PORT, host: HOST }, () => {
    console.log('[CLIENT] Підключено до сервера. Починаємо TLS-рукостискання...\n');

    const clientRandom = crypto.randomBytes(32);
    socket.clientRandom = clientRandom;

    sendPacket({
        type: 'CLIENT_HELLO',
        greeting: 'привіт',
        clientRandom: clientRandom.toString('hex')
    });
    console.log(`[1. ClientHello] Відправлено "привіт" та client_random: ${clientRandom.toString('hex')}`);
});

socket.setEncoding('utf8');

function sendPacket(obj) {
    socket.write(JSON.stringify(obj) + '\n');
}

let state = 'WAIT_SERVER_HELLO';
let sessionKey = null;
let buffer = '';

function handleMessage(msg) {
    if (state === 'WAIT_SERVER_HELLO' && msg.type === 'SERVER_HELLO') {
        const serverRandom = Buffer.from(msg.serverRandom, 'hex');
        console.log(`[2. ServerHello] Отримано "${msg.greeting}"`);
        console.log(`[2. ServerHello] Отримано server_random: ${msg.serverRandom}`);
        console.log('[2. ServerHello] Отримано відкритий ключ сервера (Крок 3 пропущено за базовим варіантом)');

        const premasterSecret = crypto.randomBytes(48);
        const encryptedPremaster = crypto.publicEncrypt(
            {
                key: msg.publicKey,
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: 'sha256'
            },
            premasterSecret
        );

        sendPacket({
            type: 'PREMASTER_SECRET',
            encryptedPremaster: encryptedPremaster.toString('base64')
        });
        console.log(`[4. Premaster] Відправлено зашифрований premaster_secret: ${premasterSecret.toString('hex')}`);

        sessionKey = deriveSessionKey(socket.clientRandom, serverRandom, premasterSecret);
        console.log(`[5. Session Key] Згенеровано сеансовий ключ (AES-256): ${sessionKey.toString('hex')}`);

        const clientFinished = encryptMessage(sessionKey, 'готовий');
        sendPacket({ type: 'CLIENT_FINISHED', payload: clientFinished });
        console.log('[6. Client Finished] Відправлено зашифроване "готовий"');
        state = 'WAIT_SERVER_FINISHED';
    }

    else if (state === 'WAIT_SERVER_FINISHED' && msg.type === 'SERVER_FINISHED') {
        const text = decryptMessage(sessionKey, msg.payload);
        console.log(`[6. Server Finished] Розшифровано повідомлення сервера: "${text}"`);

        if (text !== 'готовий') {
            throw new Error('Невірне повідомлення готовності від сервера');
        }
        console.log('[7. Handshake Complete] Рукостискання завершено! Канал захищено AES-256-GCM.');
        console.log('Введіть повідомлення для відправки в захищений чат (або "exit" для виходу):\n');
        state = 'ESTABLISHED';
        startChat();
    }

    else if (state === 'ESTABLISHED' && msg.type === 'CHAT_MESSAGE') {
        const reply = decryptMessage(sessionKey, msg.payload);
        console.log(`[CHAT <- Сервер] Шифротекст: ${msg.payload.ciphertext}`);
        console.log(`[CHAT <- Сервер] Розшифровано: ${reply}\n`);
    }

    else {
        throw new Error(`Несподіваний пакет "${msg.type}" у стані ${state}`);
    }
}

socket.on('data', (chunk) => {
    buffer += chunk;
    const lines = buffer.split('\n');
    buffer = lines.pop();

    for (const line of lines) {
        if (!line.trim()) continue;
        try {
            handleMessage(JSON.parse(line));
        } catch (e) {
            console.error('[CLIENT] Помилка обробки пакета:', e.message);
            socket.destroy();
            return;
        }
    }
});

function startChat() {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.on('line', (line) => {
        if (line.trim().toLowerCase() === 'exit') {
            rl.close();
            return;
        }
        if (!line.trim()) return;
        const encrypted = encryptMessage(sessionKey, line.trim());
        sendPacket({ type: 'CHAT_MESSAGE', payload: encrypted });
    });
    rl.on('close', () => setTimeout(() => socket.end(), 300));
}

socket.on('close', () => {
    console.log('[CLIENT] З\'єднання закрито');
    process.exit(0);
});
socket.on('error', (err) => console.error('[CLIENT ERROR]', err.message));
