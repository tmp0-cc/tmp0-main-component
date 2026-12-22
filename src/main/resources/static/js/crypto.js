const E2ECrypto = {
    VERSION: new Uint8Array([0x45, 0x32, 0x45, 0x01]),
    SALT_LENGTH: 16,
    IV_LENGTH: 12,
    // Strengthened Argon2id parameters for better resistance against GPU attacks
    // Time cost: 6 iterations (was 4) - increases computational cost
    // Memory cost: 256 MB (was 128 MB) - makes GPU attacks more expensive
    ARGON2_TIME_COST: 6,
    ARGON2_MEMORY_COST: 262144,  // 256 MB
    ARGON2_PARALLELISM: 4,
    ARGON2_HASH_LENGTH: 32,

    async deriveKey(password, salt) {
        const result = await argon2.hash({
            pass: password,
            salt: salt,
            time: this.ARGON2_TIME_COST,
            mem: this.ARGON2_MEMORY_COST,
            parallelism: this.ARGON2_PARALLELISM,
            hashLen: this.ARGON2_HASH_LENGTH,
            type: argon2.ArgonType.Argon2id
        });

        return await crypto.subtle.importKey(
            'raw',
            result.hash,
            { name: 'AES-GCM' },
            false,
            ['encrypt', 'decrypt']
        );
    },

    async encrypt(fileData, password, onProgress) {
        if (onProgress) onProgress('Generating encryption keys...');

        const salt = crypto.getRandomValues(new Uint8Array(this.SALT_LENGTH));
        const iv = crypto.getRandomValues(new Uint8Array(this.IV_LENGTH));
        const key = await this.deriveKey(password, salt);

        if (onProgress) onProgress('Encrypting file...');

        const encryptedData = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv: iv },
            key,
            fileData
        );

        const result = new Uint8Array(
            this.VERSION.length + salt.length + iv.length + encryptedData.byteLength
        );

        let offset = 0;
        result.set(this.VERSION, offset); offset += this.VERSION.length;
        result.set(salt, offset); offset += salt.length;
        result.set(iv, offset); offset += iv.length;
        result.set(new Uint8Array(encryptedData), offset);

        return result.buffer;
    },

    async decrypt(encryptedBuffer, password, onProgress) {
        const data = new Uint8Array(encryptedBuffer);

        const headerLength = this.VERSION.length + this.SALT_LENGTH + this.IV_LENGTH;
        if (data.length < headerLength + 16) {
            throw new Error('Invalid encrypted file format');
        }

        let offset = 0;

        const version = data.slice(offset, offset + this.VERSION.length);
        offset += this.VERSION.length;

        if (!this.arraysEqual(version, this.VERSION)) {
            throw new Error('Unsupported encryption version');
        }

        const salt = data.slice(offset, offset + this.SALT_LENGTH);
        offset += this.SALT_LENGTH;

        const iv = data.slice(offset, offset + this.IV_LENGTH);
        offset += this.IV_LENGTH;

        // A view, not a copy — slice() would duplicate the whole file in memory
        const ciphertext = data.subarray(offset);

        if (onProgress) onProgress('Deriving decryption key...');

        const key = await this.deriveKey(password, salt);

        if (onProgress) onProgress('Decrypting file...');

        try {
            const decryptedData = await crypto.subtle.decrypt(
                { name: 'AES-GCM', iv: iv },
                key,
                ciphertext
            );
            return decryptedData;
        } catch (e) {
            // Flagged so callers can tell a failed tag check from e.g. Argon2 running out of memory
            const wrongPassword = new Error('Decryption failed - incorrect password');
            wrongPassword.wrongPassword = true;
            throw wrongPassword;
        }
    },

    isEncrypted(data) {
        if (data.byteLength < this.VERSION.length) return false;
        const version = new Uint8Array(data.slice(0, this.VERSION.length));
        return this.arraysEqual(version, this.VERSION);
    },

    // Constant-time comparison to prevent timing attacks
    // XORs all bytes and checks final result, ensuring comparison time is independent of content
    arraysEqual(a, b) {
        if (a.length !== b.length) return false;
        let result = 0;
        for (let i = 0; i < a.length; i++) {
            result |= a[i] ^ b[i];
        }
        return result === 0;
    }
};
