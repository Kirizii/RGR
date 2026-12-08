const net = require('net');
const crypto = require('crypto');

const PORT = 4000;
const HOST = '127.0.0.1';

console.log('[SERVER] Генерація RSA-2048 ключів сервера...');
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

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

const server = net.createServer((socket) => {
    console.log('\n[SERVER] Нове TCP-з\'єднання від клієнта');

    socket.setEncoding('utf8');

    let state = 'WAIT_CLIENT_HELLO';
    let clientRandom = null;
    let serverRandom = null;
    let sessionKey = null;
    let buffer = '';

    function sendPacket(obj) {
        socket.write(JSON.stringify(obj) + '\n');
    }

    function handleMessage(msg) {
        if (state === 'WAIT_CLIENT_HELLO' && msg.type === 'CLIENT_HELLO') {
            clientRandom = Buffer.from(msg.clientRandom, 'hex');
            console.log(`[1. ClientHello] Отримано "${msg.greeting}" та client_random: ${msg.clientRandom}`);

            serverRandom = crypto.randomBytes(32);
            sendPacket({
                type: 'SERVER_HELLO',
                greeting: 'привіт сервера',
                serverRandom: serverRandom.toString('hex'),
                publicKey: publicKey
            });
            console.log('[2. ServerHello] Відправлено "привіт сервера"');
            console.log(`[2. ServerHello] Відправлено server_random: ${serverRandom.toString('hex')}`);
            console.log('[2. ServerHello] Відправлено відкритий RSA-ключ сервера');
            state = 'WAIT_PREMASTER';
        }

        else if (state === 'WAIT_PREMASTER' && msg.type === 'PREMASTER_SECRET') {
            const encryptedPremaster = Buffer.from(msg.encryptedPremaster, 'base64');
            const premasterSecret = crypto.privateDecrypt(
                {
                    key: privateKey,
                    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                    oaepHash: 'sha256'
                },
                encryptedPremaster
            );
            console.log(`[4. Premaster] Розшифровано premaster_secret: ${premasterSecret.toString('hex')}`);

            sessionKey = deriveSessionKey(clientRandom, serverRandom, premasterSecret);
            console.log(`[5. Session Key] Згенеровано сеансовий ключ (AES-256): ${sessionKey.toString('hex')}`);
            state = 'WAIT_CLIENT_FINISHED';
        }

        else if (state === 'WAIT_CLIENT_FINISHED' && msg.type === 'CLIENT_FINISHED') {
            const text = decryptMessage(sessionKey, msg.payload);
            console.log(`[6. Client Finished] Розшифровано повідомлення клієнта: "${text}"`);

            if (text !== 'готовий') {
                console.error('[ERROR] Невірне повідомлення готовності!');
                socket.destroy();
                return;
            }

            const serverFinished = encryptMessage(sessionKey, 'готовий');
            sendPacket({ type: 'SERVER_FINISHED', payload: serverFinished });
            console.log('[6. Server Finished] Відправлено зашифроване "готовий"');
            console.log('[7. Handshake Complete] Захищений симетричний канал AES-256-GCM встановлено!\n');
            state = 'ESTABLISHED';
        }

        else if (state === 'ESTABLISHED' && msg.type === 'CHAT_MESSAGE') {
            const plaintext = decryptMessage(sessionKey, msg.payload);
            console.log(`[CHAT <- Клієнт] Шифротекст: ${msg.payload.ciphertext}`);
            console.log(`[CHAT <- Клієнт] Розшифровано: "${plaintext}"`);

            const replyText = `Сервер прийняв (${new Date().toLocaleTimeString()}): "${plaintext}"`;
            const encryptedReply = encryptMessage(sessionKey, replyText);
            sendPacket({ type: 'CHAT_MESSAGE', payload: encryptedReply });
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
                console.error('[SERVER] Помилка обробки пакета:', e.message);
                socket.destroy();
                return;
            }
        }
    });

    socket.on('close', () => console.log('[SERVER] Клієнт від\'єднався'));
    socket.on('error', (err) => console.error('[SERVER ERROR]', err.message));
});

server.listen(PORT, HOST, () => {
    console.log(`[SERVER] TLS-імітатор слухає на ${HOST}:${PORT}`);
});