document.addEventListener('DOMContentLoaded', function() {
    function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    const uploadBtn = document.getElementById('uploadBtn');
    const fileInput = document.getElementById('fileInput');
    const uploadOptions = document.getElementById('uploadOptions');
    const cancelBtn = document.getElementById('cancelBtn');
    const confirmUploadBtn = document.getElementById('confirmUploadBtn');
    const uploadProgress = document.getElementById('uploadProgress');
    const progressFill = document.getElementById('progressFill');
    const progressText = document.getElementById('progressText');
    const progressStatus = document.getElementById('progressStatus');
    const progressSpeed = document.getElementById('progressSpeed');
    const progressEta = document.getElementById('progressEta');

    // Upload tracking for speed/ETA
    let uploadStartTime = 0;
    let lastProgressUpdate = 0;
    let lastBytesLoaded = 0;
    const uploadResult = document.getElementById('uploadResult');
    const downloadLink = document.getElementById('downloadLink');
    const copyLinkBtn = document.getElementById('copyLinkBtn');
    const uploadAnotherBtn = document.getElementById('uploadAnotherBtn');
    const uploadSection = document.querySelector('.upload-section');
    const dropZone = document.getElementById('dropZone');
    const deleteLink = document.getElementById('deleteLink');
    const copyDeleteBtn = document.getElementById('copyDeleteBtn');
    const qrCodeContainer = document.getElementById('qrCode');
    const uploadBlocked = document.getElementById('uploadBlocked');
    const uploadError = document.getElementById('uploadError');
    const cancelUploadBtn = document.getElementById('cancelUploadBtn');
    const retryUploadBtn = document.getElementById('retryUploadBtn');

    // The upload on its way: what Cancel stops, what "Try again" continues, and what the
    // warning before leaving the page is about. Null whenever nothing would be lost.
    let job = null;

    // Waits between attempts at one chunk, about a minute in all: enough for a router to
    // restart or a laptop to change networks. After that the upload waits for "Try again".
    const CHUNK_RETRY_WAITS = [1000, 2000, 4000, 8000, 15000, 30000];

    document.getElementById('uploadBlockedDismiss').addEventListener('click', () => {
        uploadBlocked.classList.add('hidden');
    });

    // QR Code instance
    let qrCode = null;

    const fileListSingle = document.getElementById('fileListSingle');
    const selectedFileName = document.getElementById('selectedFileName');
    const selectedFileSize = document.getElementById('selectedFileSize');

    const fileListMultiple = document.getElementById('fileListMultiple');
    const fileCount = document.getElementById('fileCount');
    const fileList = document.getElementById('fileList');
    const totalSize = document.getElementById('totalSize');

    let selectedFiles = [];
    let dragCounter = 0;
    let pendingTextFile = null; // For snippet choice modal

    // Fallback only. The server is authoritative: it rejects chunks larger than its own
    // configured size and cross-checks totalChunks against totalSize, so we ask it first
    // and fall back to this if /api/v2/config is unreachable.
    const DEFAULT_CHUNK_SIZE = 5 * 1024 * 1024;
    const CHUNK_THRESHOLD = 10 * 1024 * 1024;

    // How many chunks travel at once unless the server says otherwise
    const DEFAULT_PARALLEL_UPLOADS = 3;
    const MAX_PARALLEL_UPLOADS = 6;

    let cachedChunkSettings = null;

    async function getServerChunkSettings() {
        if (cachedChunkSettings) return cachedChunkSettings;
        const settings = { chunkSize: DEFAULT_CHUNK_SIZE, parallelUploads: DEFAULT_PARALLEL_UPLOADS };
        try {
            const response = await fetch('/api/v2/config');
            if (response.ok) {
                const config = await response.json();
                const chunked = config.chunkedUpload || {};
                if (Number.isInteger(chunked.chunkSize) && chunked.chunkSize > 0) {
                    settings.chunkSize = chunked.chunkSize;
                }
                if (Number.isInteger(chunked.parallelUploads) && chunked.parallelUploads > 0) {
                    settings.parallelUploads = Math.min(chunked.parallelUploads, MAX_PARALLEL_UPLOADS);
                }
            }
        } catch (err) {
            console.warn('Could not read chunk settings from server, using defaults', err);
        }
        cachedChunkSettings = settings;
        return settings;
    }

    // Text/code file extensions that can be shared as snippets
    const SNIPPET_EXTENSIONS = {
        // Text
        'txt': 'plain', 'log': 'plain',
        // Config
        'yaml': 'yaml', 'yml': 'yaml', 'json': 'json', 'xml': 'xml', 'ini': 'ini',
        // Code
        'java': 'java', 'js': 'javascript', 'ts': 'typescript', 'tsx': 'typescript',
        'py': 'python', 'kt': 'kotlin', 'scala': 'scala', 'cpp': 'cpp', 'cc': 'cpp',
        'cs': 'csharp', 'sh': 'shell', 'bash': 'shell', 'rb': 'ruby', 'rs': 'rust',
        'sql': 'sql', 'go': 'go', 'lua': 'lua', 'swift': 'swift', 'c': 'c', 'h': 'c',
        // Web
        'html': 'html', 'htm': 'html', 'css': 'css', 'scss': 'scss', 'sass': 'scss',
        'php': 'php', 'graphql': 'graphql', 'gql': 'graphql',
        // Misc
        'diff': 'diff', 'patch': 'diff', 'dockerfile': 'dockerfile',
        'md': 'markdown', 'markdown': 'markdown', 'proto': 'proto'
    };

    const MAX_SNIPPET_LINES = 10000;
    const MAX_SNIPPET_CHARS = 100000;

    // Auto-detect language from content
    function detectLanguage(content) {
        const trimmed = content.trim();
        const firstLine = trimmed.split('\n')[0].trim();
        const lines = trimmed.split('\n').slice(0, 20).join('\n'); // Check first 20 lines

        // JSON - starts with { or [ and has valid JSON structure
        if (/^[\[{]/.test(trimmed) && /[}\]]$/.test(trimmed.trim())) {
            try {
                JSON.parse(trimmed);
                return 'json';
            } catch (e) {}
        }

        // XML/HTML - starts with < and has tags
        if (/^<[\?!]?[a-zA-Z]/.test(trimmed)) {
            if (/<(!DOCTYPE html|html|head|body|div|span|script|style)/i.test(lines)) {
                return 'html';
            }
            return 'xml';
        }

        // Shebang detection
        if (firstLine.startsWith('#!')) {
            if (/python/.test(firstLine)) return 'python';
            if (/node|deno|bun/.test(firstLine)) return 'javascript';
            if (/ruby/.test(firstLine)) return 'ruby';
            if (/bash|sh|zsh/.test(firstLine)) return 'shell';
            if (/perl/.test(firstLine)) return 'perl';
            if (/php/.test(firstLine)) return 'php';
        }

        // Dockerfile
        if (/^FROM\s+\S+/m.test(trimmed) && /^(RUN|CMD|COPY|ADD|WORKDIR|EXPOSE|ENV)\s/m.test(trimmed)) {
            return 'dockerfile';
        }

        // YAML - has key: value without quotes, often starts with --- or has consistent indentation
        if (/^---\s*$/.test(firstLine) || /^[a-zA-Z_][a-zA-Z0-9_]*:\s*(\S|$)/m.test(trimmed)) {
            if (!/[{}\[\];]/.test(lines) || /:\s*[|>]/.test(lines)) {
                return 'yaml';
            }
        }

        // Markdown - has headers, lists, links
        if (/^#{1,6}\s+\S/.test(trimmed) || /^\s*[-*+]\s+/.test(lines) || /\[.+\]\(.+\)/.test(lines)) {
            return 'markdown';
        }

        // SQL
        if (/^(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|WITH)\s/im.test(trimmed)) {
            return 'sql';
        }

        // CSS/SCSS
        if (/^[.#@][a-zA-Z][\w-]*\s*\{/.test(trimmed) || /^[a-z-]+\s*:\s*[^;]+;/m.test(trimmed)) {
            if (/@mixin|@include|\$[a-zA-Z]/.test(lines)) return 'scss';
            return 'css';
        }

        // Java
        if (/^(package|import)\s+[\w.]+;/m.test(trimmed) ||
            /public\s+(class|interface|enum)\s+\w+/.test(lines) ||
            /System\.out\.print/.test(lines)) {
            return 'java';
        }

        // Kotlin
        if (/^(package|import)\s+[\w.]+$/m.test(trimmed) &&
            (/fun\s+\w+\s*\(/.test(lines) || /val\s+\w+\s*[=:]/.test(lines))) {
            return 'kotlin';
        }

        // Go
        if (/^package\s+\w+\s*$/m.test(trimmed) && /^import\s+/.test(lines)) {
            return 'go';
        }
        if (/func\s+\w+\s*\([^)]*\)\s*(\w+|\([^)]*\))?\s*\{/.test(lines)) {
            return 'go';
        }

        // Rust
        if (/^(use|mod|pub|fn|impl|struct|enum|trait)\s+/.test(trimmed) ||
            /fn\s+\w+\s*\([^)]*\)\s*(->)?/.test(lines) ||
            /let\s+mut\s+/.test(lines)) {
            return 'rust';
        }

        // Python
        if (/^(import|from)\s+\w+/.test(trimmed) ||
            /def\s+\w+\s*\(/.test(lines) ||
            /class\s+\w+\s*(\(|:)/.test(lines) ||
            /if\s+__name__\s*==/.test(lines)) {
            return 'python';
        }

        // TypeScript (check before JavaScript)
        if (/:\s*(string|number|boolean|any|void|never)\s*[;=,)\]]/.test(lines) ||
            /interface\s+\w+\s*\{/.test(lines) ||
            /type\s+\w+\s*=/.test(lines) ||
            /<\w+>/.test(lines) && /:\s*\w+/.test(lines)) {
            return 'typescript';
        }

        // JavaScript
        if (/^(const|let|var|function|class|import|export)\s+/.test(trimmed) ||
            /=>\s*\{?/.test(lines) ||
            /\.(then|catch|finally)\s*\(/.test(lines) ||
            /document\.|window\.|console\./.test(lines)) {
            return 'javascript';
        }

        // C++
        if (/#include\s*<[^>]+>/.test(trimmed) && /std::/.test(lines)) {
            return 'cpp';
        }
        if (/class\s+\w+\s*\{/.test(lines) && /(public:|private:|protected:)/.test(lines)) {
            return 'cpp';
        }

        // C
        if (/#include\s*<[^>]+>/.test(trimmed) && /int\s+main\s*\(/.test(lines)) {
            return 'c';
        }

        // C#
        if (/^using\s+[\w.]+;/m.test(trimmed) && /namespace\s+\w+/.test(lines)) {
            return 'csharp';
        }

        // PHP
        if (/^<\?php/.test(trimmed) || /\$[a-zA-Z_]\w*\s*=/.test(lines)) {
            return 'php';
        }

        // Ruby
        if (/^(require|gem)\s+['"]/.test(trimmed) ||
            /def\s+\w+(\s*\(|$)/.test(lines) && /end\s*$/.test(lines)) {
            return 'ruby';
        }

        // Shell/Bash
        if (/^(export|alias|source|echo|if|for|while|case)\s+/.test(trimmed) ||
            /\$\{?\w+\}?/.test(lines) && /\|\||\&\&/.test(lines)) {
            return 'shell';
        }

        // Swift
        if (/^import\s+(Foundation|UIKit|SwiftUI)/.test(trimmed) ||
            /func\s+\w+\s*\([^)]*\)\s*(->|throws)/.test(lines) ||
            /guard\s+let|if\s+let/.test(lines)) {
            return 'swift';
        }

        // Diff/Patch
        if (/^(---|\+\+\+|@@\s+-\d+,\d+\s+\+\d+,\d+\s+@@)/.test(trimmed)) {
            return 'diff';
        }

        // INI
        if (/^\[[\w\s]+\]\s*$/m.test(trimmed) && /^\w+\s*=\s*.+$/m.test(lines)) {
            return 'ini';
        }

        // Default to plain text
        return 'plain';
    }

    const passwordInput = document.getElementById('password');
    const strengthIndicator = document.getElementById('strengthIndicator');

    if (passwordInput && strengthIndicator) {
        passwordInput.addEventListener('input', function() {
            const password = this.value;

            if (password.length === 0) {
                strengthIndicator.classList.add('hidden');
                return;
            }

            strengthIndicator.classList.remove('hidden');
            strengthIndicator.classList.remove('strength-weak', 'strength-medium', 'strength-strong');

            const strength = calculatePasswordStrength(password);

            if (strength < 3) {
                strengthIndicator.classList.add('strength-weak');
            } else if (strength < 5) {
                strengthIndicator.classList.add('strength-medium');
            } else {
                strengthIndicator.classList.add('strength-strong');
            }
        });
    }

    function calculatePasswordStrength(password) {
        let strength = 0;
        if (password.length >= 8) strength++;
        if (password.length >= 12) strength++;
        if (password.length >= 16) strength++;
        if (/[a-z]/.test(password)) strength++;
        if (/[A-Z]/.test(password)) strength++;
        if (/[0-9]/.test(password)) strength++;
        if (/[^a-zA-Z0-9]/.test(password)) strength++;
        return strength;
    }

    // Calculate password entropy in bits
    function calculateEntropy(password) {
        let charsetSize = 0;
        if (/[a-z]/.test(password)) charsetSize += 26;
        if (/[A-Z]/.test(password)) charsetSize += 26;
        if (/[0-9]/.test(password)) charsetSize += 10;
        if (/[^a-zA-Z0-9]/.test(password)) charsetSize += 32;
        if (charsetSize === 0 || password.length === 0) return 0;
        return Math.floor(password.length * Math.log2(charsetSize));
    }

    // Generate a strong random password (20 chars, ~130 bits entropy)
    function generateStrongPassword() {
        const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*-_=+';
        const array = new Uint32Array(20);
        crypto.getRandomValues(array);
        return Array.from(array, v => chars[v % chars.length]).join('');
    }

    const MIN_PASSWORD_ENTROPY = 50; // Minimum 50 bits entropy for E2EE

    function getFileTypeIcon(fileName) {
        const ext = fileName.split('.').pop().toLowerCase();
        const iconMap = {
            'jpg': 'fa-file-image', 'jpeg': 'fa-file-image', 'png': 'fa-file-image',
            'gif': 'fa-file-image', 'webp': 'fa-file-image', 'svg': 'fa-file-image',
            'bmp': 'fa-file-image', 'ico': 'fa-file-image',
            'mp4': 'fa-file-video', 'mkv': 'fa-file-video', 'avi': 'fa-file-video',
            'mov': 'fa-file-video', 'wmv': 'fa-file-video', 'webm': 'fa-file-video',
            'mp3': 'fa-file-audio', 'wav': 'fa-file-audio', 'flac': 'fa-file-audio',
            'ogg': 'fa-file-audio', 'aac': 'fa-file-audio', 'm4a': 'fa-file-audio',
            'pdf': 'fa-file-pdf',
            'doc': 'fa-file-word', 'docx': 'fa-file-word',
            'xls': 'fa-file-excel', 'xlsx': 'fa-file-excel',
            'ppt': 'fa-file-powerpoint', 'pptx': 'fa-file-powerpoint',
            'txt': 'fa-file-lines', 'rtf': 'fa-file-lines',
            'js': 'fa-file-code', 'ts': 'fa-file-code', 'py': 'fa-file-code',
            'java': 'fa-file-code', 'c': 'fa-file-code', 'cpp': 'fa-file-code',
            'html': 'fa-file-code', 'css': 'fa-file-code', 'json': 'fa-file-code',
            'xml': 'fa-file-code', 'sql': 'fa-file-code', 'sh': 'fa-file-code',
            'zip': 'fa-file-zipper', 'rar': 'fa-file-zipper', '7z': 'fa-file-zipper',
            'tar': 'fa-file-zipper', 'gz': 'fa-file-zipper',
        };
        return iconMap[ext] || 'fa-file';
    }

    document.addEventListener('paste', (e) => {
        const activeElement = document.activeElement;
        const isTextInput = activeElement &&
            (activeElement.tagName === 'TEXTAREA' ||
             (activeElement.tagName === 'INPUT' && activeElement.type !== 'file'));

        if (isTextInput) return;

        // Pasted content starts a new share. With a file already chosen, on its way or just
        // shared, it would replace that instead.
        if (uploadSection.classList.contains('hidden')) return;

        const items = e.clipboardData?.items;
        if (!items) return;

        const files = [];
        let textContent = null;

        for (let i = 0; i < items.length; i++) {
            const item = items[i];
            if (item.kind === 'file') {
                const file = item.getAsFile();
                if (file) files.push(file);
            } else if (item.kind === 'string' && item.type === 'text/plain') {
                // Get plain text from clipboard
                item.getAsString((text) => {
                    if (text && text.trim().length > 0) {
                        // Hand pasted text off directly to the /paste editor
                        redirectToPaste(text.trim(), 'plain', null);
                    }
                });
            }
        }

        if (files.length > 0) {
            e.preventDefault();
            handleFiles(files);
        } else if (items.length > 0) {
            e.preventDefault(); // Prevent default for text paste too
        }
    });

    document.addEventListener('click', (e) => {
        const tag = e.target.tagName.toLowerCase();
        const isInteractive = ['button', 'a', 'input', 'select', 'textarea', 'label'].includes(tag) ||
                              e.target.closest('button, a, input, select, textarea, label, .upload-section, #uploadOptions, #uploadResult, #uploadProgress');

        if (!isInteractive) {
            const effect = document.createElement('div');
            effect.className = 'click-effect';
            effect.style.left = e.clientX + 'px';
            effect.style.top = e.clientY + 'px';
            effect.style.backgroundColor = 'rgba(255,255,255,0.3)';
            document.body.appendChild(effect);
            setTimeout(() => effect.remove(), 400);
        }
    });

    ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(eventName => {
        document.body.addEventListener(eventName, preventDefaults, false);
    });

    function preventDefaults(e) {
        e.preventDefault();
        e.stopPropagation();
    }

    document.body.addEventListener('dragenter', (e) => {
        dragCounter++;
        if (e.dataTransfer.types.includes('Files')) {
            dropZone.classList.remove('hidden');
            dropZone.querySelector('.absolute.inset-0.flex')?.classList.add('drop-zone-active');
        }
    });

    document.body.addEventListener('dragleave', () => {
        dragCounter--;
        if (dragCounter === 0) {
            dropZone.classList.add('hidden');
            dropZone.querySelector('.drop-zone-active')?.classList.remove('drop-zone-active');
        }
    });

    document.body.addEventListener('dragover', (e) => {
        e.dataTransfer.dropEffect = 'copy';
    });

    document.body.addEventListener('drop', (e) => {
        dragCounter = 0;
        dropZone.classList.add('hidden');
        dropZone.querySelector('.drop-zone-active')?.classList.remove('drop-zone-active');

        const files = Array.from(e.dataTransfer.files);
        if (files.length > 0) {
            handleFiles(files);
        }
    });

    uploadBtn.addEventListener('click', () => fileInput.click());

    fileInput.addEventListener('change', (e) => {
        const files = Array.from(e.target.files);
        if (files.length > 0) {
            handleFiles(files);
        }
    });

    function handleFiles(files) {
        // Dropped or pasted while an upload is on its way: that one keeps the page
        if (job) return;

        const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
        const maxSize = 2 * 1024 * 1024 * 1024;

        if (totalBytes > maxSize) {
            showNotification('Total size exceeds 2 GB limit');
            return;
        }

        // Check if single text file that could be a snippet
        if (files.length === 1) {
            const file = files[0];
            const ext = file.name.split('.').pop().toLowerCase();
            const language = SNIPPET_EXTENSIONS[ext];

            // If it's a text file and small enough, ask user
            if (language && file.size <= MAX_SNIPPET_CHARS) {
                pendingTextFile = file;
                showSnippetChoiceModal(file, language);
                return;
            }
        }

        proceedWithFileUpload(files);
    }

    function proceedWithFileUpload(files) {
        const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
        selectedFiles = files;
        uploadBlocked.classList.add('hidden');
        uploadError.classList.add('hidden');

        if (files.length === 1) {
            fileListSingle.classList.remove('hidden');
            fileListMultiple.classList.add('hidden');
            selectedFileName.textContent = files[0].name;
            selectedFileSize.textContent = formatFileSize(files[0].size);
            const fileTypeIcon = document.getElementById('fileTypeIcon');
            fileTypeIcon.className = `fa-solid ${getFileTypeIcon(files[0].name)} text-lg opacity-40`;
        } else {
            fileListSingle.classList.add('hidden');
            fileListMultiple.classList.remove('hidden');
            fileCount.textContent = files.length;
            fileList.innerHTML = files.map(f => `<div class="truncate">${escapeHtml(f.name)}</div>`).join('');
            totalSize.textContent = formatFileSize(totalBytes);
        }

        uploadSection.classList.add('hidden');
        uploadResult.classList.add('hidden');
        uploadProgress.classList.add('hidden');
        uploadOptions.classList.remove('hidden');
        restoreUploadSettings();
        syncZeroKnowledge();
    }

    function showSnippetChoiceModal(file, language) {
        const modal = document.getElementById('snippetChoiceModal');
        const fileName = document.getElementById('snippetChoiceFileName');
        const fileSize = document.getElementById('snippetChoiceFileSize');

        if (modal && fileName && fileSize) {
            fileName.textContent = file.name;
            fileSize.textContent = formatFileSize(file.size);
            modal.classList.remove('hidden');
        }
    }

    function hideSnippetChoiceModal() {
        const modal = document.getElementById('snippetChoiceModal');
        if (modal) modal.classList.add('hidden');
        pendingTextFile = null;
    }

    // No-encryption warning modal handlers
    document.getElementById('noEncryptionAddPassword')?.addEventListener('click', () => {
        document.getElementById('noEncryptionWarningModal')?.classList.add('hidden');
        document.getElementById('password')?.focus();
    });

    document.getElementById('noEncryptionProceed')?.addEventListener('click', () => {
        document.getElementById('noEncryptionWarningModal')?.classList.add('hidden');
        pendingUploadConfirmed = true;
        confirmUploadBtn.click();
    });

    document.getElementById('noEncryptionWarningCancel')?.addEventListener('click', () => {
        document.getElementById('noEncryptionWarningModal')?.classList.add('hidden');
    });

    // Choice modal buttons
    document.getElementById('choiceUploadAsFile')?.addEventListener('click', () => {
        if (pendingTextFile) {
            const file = pendingTextFile;
            hideSnippetChoiceModal();
            proceedWithFileUpload([file]);
        }
    });

    document.getElementById('choiceUploadAsSnippet')?.addEventListener('click', async () => {
        if (pendingTextFile) {
            const file = pendingTextFile;
            const ext = file.name.split('.').pop().toLowerCase();
            const language = SNIPPET_EXTENSIONS[ext] || 'plain';
            hideSnippetChoiceModal();

            try {
                const text = await file.text();
                redirectToPaste(text, language, file.name.replace(/\.[^.]+$/, ''));
            } catch (err) {
                showNotification('Failed to read file');
            }
        }
    });

    document.getElementById('snippetChoiceCancel')?.addEventListener('click', () => {
        hideSnippetChoiceModal();
    });

    // Hand off pasted text / dropped text-files to the dedicated /paste editor.
    function redirectToPaste(content, language, title) {
        const lines = content.split('\n').length;
        if (lines > MAX_SNIPPET_LINES) {
            showNotification(`Content exceeds ${MAX_SNIPPET_LINES} lines limit`);
            return;
        }
        if (content.length > MAX_SNIPPET_CHARS) {
            showNotification(`Content exceeds ${MAX_SNIPPET_CHARS} characters limit`);
            return;
        }
        let detectedLanguage = language;
        if (!language || language === 'plain') {
            detectedLanguage = detectLanguage(content);
        }
        try {
            sessionStorage.setItem('tmp0_paste_content', content);
            sessionStorage.setItem('tmp0_paste_language', detectedLanguage || 'plain');
            sessionStorage.setItem('tmp0_paste_title', title || '');
        } catch (e) { /* fall through */ }
        window.location.href = '/paste';
    }

    // Generate password button
    document.getElementById('generatePasswordBtn')?.addEventListener('click', () => {
        const pwd = generateStrongPassword();
        const passwordField = document.getElementById('password');
        if (passwordField) {
            passwordField.value = pwd;
            passwordField.type = 'text'; // Show the generated password
            passwordField.dispatchEvent(new Event('input'));
            // Auto-copy to clipboard
            navigator.clipboard.writeText(pwd).then(() => {
                showNotification('Strong password generated and copied to clipboard!');
            }).catch(() => {
                showNotification('Strong password generated. Please copy it manually.');
            });
        }
    });

    // Toggle password visibility
    document.getElementById('togglePasswordBtn')?.addEventListener('click', () => {
        const passwordField = document.getElementById('password');
        const icon = document.getElementById('togglePasswordIcon');
        if (passwordField) {
            if (passwordField.type === 'password') {
                passwordField.type = 'text';
                if (icon) icon.className = 'fa-solid fa-eye-slash';
            } else {
                passwordField.type = 'password';
                if (icon) icon.className = 'fa-solid fa-eye';
            }
        }
    });

    // Update entropy display alongside strength indicator
    if (passwordInput) {
        passwordInput.addEventListener('input', function() {
            const entropyDisplay = document.getElementById('entropyDisplay');
            if (entropyDisplay) {
                const entropy = calculateEntropy(this.value);
                if (this.value.length === 0) {
                    entropyDisplay.classList.add('hidden');
                } else {
                    entropyDisplay.classList.remove('hidden');
                    entropyDisplay.textContent = entropy + ' bits';
                    if (entropy < MIN_PASSWORD_ENTROPY) {
                        entropyDisplay.classList.add('text-red-400/60');
                        entropyDisplay.classList.remove('text-white/30');
                    } else {
                        entropyDisplay.classList.remove('text-red-400/60');
                        entropyDisplay.classList.add('text-white/30');
                    }
                }
            }

            syncZeroKnowledge();
        });
    }

    // Zero-knowledge mode needs a password. Without one the toggle is off and locked; with
    // one it returns to what was last chosen, which is also what is remembered for next time.
    const zkCheckbox = document.getElementById('zeroKnowledgeMode');
    let zeroKnowledgeWanted = false;

    function syncZeroKnowledge() {
        if (!zkCheckbox) return;
        const hasPassword = document.getElementById('password').value.length > 0;
        zkCheckbox.disabled = !hasPassword;
        zkCheckbox.checked = hasPassword && zeroKnowledgeWanted;
        zkCheckbox.closest('label')?.classList.toggle('opacity-40', !hasPassword);
    }

    if (zkCheckbox) {
        zkCheckbox.addEventListener('change', function() {
            zeroKnowledgeWanted = this.checked;
        });
    }

    cancelBtn.addEventListener('click', resetUpload);

    // No-encryption warning modal
    let pendingUploadConfirmed = false;

    confirmUploadBtn.addEventListener('click', async () => {
        if (selectedFiles.length === 0 || job) return;
        uploadError.classList.add('hidden');

        // The server refuses these too, but only once the whole file has been sent
        if (!document.getElementById('maxDownloads').checkValidity()) {
            returnToOptions('The download limit must be a whole number of at least 1. Leave it empty for no limit.');
            return;
        }
        // Counted as it is sent: a line break goes out as two characters
        if (document.getElementById('note').value.replace(/\r?\n/g, '\r\n').length > 1000) {
            returnToOptions('The note is too long, keep it under 1000 characters (a line break counts as two).');
            return;
        }

        const password = document.getElementById('password').value;

        // Warn if uploading without encryption
        if (!password && !pendingUploadConfirmed) {
            const modal = document.getElementById('noEncryptionWarningModal');
            if (modal) {
                modal.classList.remove('hidden');
                return;
            }
        }
        pendingUploadConfirmed = false;

        // Check minimum password entropy
        if (password && calculateEntropy(password) < MIN_PASSWORD_ENTROPY) {
            returnToOptions('Password too weak (min. ' + MIN_PASSWORD_ENTROPY + ' bits entropy). Use the generator or a longer password.');
            return;
        }

        const storageTime = document.getElementById('storageTime').value;
        const burnAfterReading = document.getElementById('burnAfterReading')?.checked || false;

        // Save settings to localStorage for next upload
        saveUploadSettings(storageTime, burnAfterReading, zeroKnowledgeWanted);

        const current = job = {
            cancelled: false,
            controller: new AbortController(),
            session: null,              // the chunked upload on the server, once it is started
            file: null,
            fileName: null,
            clientEncrypted: false,
            multiple: selectedFiles.length > 1,
            options: {
                maxDownloads: document.getElementById('maxDownloads').value,
                storageTime,
                note: document.getElementById('note').value,
                burnAfterReading,
                zeroKnowledge: zkCheckbox?.checked || false
            }
        };

        // Ends this attempt with the reason, unless Cancel already has
        const giveUp = (message) => {
            if (current.cancelled) return;
            job = null;
            returnToOptions(message);
        };

        uploadOptions.classList.add('hidden');
        uploadProgress.classList.remove('hidden');
        retryUploadBtn.classList.add('hidden');
        progressFill.style.width = '0%';
        progressText.textContent = '0%';
        progressSpeed.textContent = '';
        progressEta.textContent = '';

        let fileToUpload;
        let fileName;

        if (selectedFiles.length === 1) {
            progressStatus.textContent = 'Uploading...';
            fileToUpload = selectedFiles[0];
            fileName = selectedFiles[0].name;
        } else {
            progressStatus.textContent = 'Creating archive...';

            try {
                const zip = new JSZip();

                for (const file of selectedFiles) {
                    zip.file(file.name, file);
                }

                const zipBlob = await zip.generateAsync({
                    type: 'blob',
                    compression: 'DEFLATE',
                    compressionOptions: { level: 6 }
                }, (metadata) => {
                    if (current.cancelled) return;
                    const percent = Math.round(metadata.percent);
                    progressFill.style.width = (percent * 0.5) + '%';
                    progressText.textContent = Math.round(percent * 0.5) + '%';
                });

                if (zipBlob.size > 2 * 1024 * 1024 * 1024) {
                    giveUp('Archive exceeds 2 GB limit');
                    return;
                }

                fileToUpload = new File([zipBlob], 'archive.zip', { type: 'application/zip' });
                fileName = 'archive.zip';

            } catch (err) {
                giveUp('Failed to create archive');
                return;
            }
            // Cancel cannot stop the packing, only keep its result from being sent
            if (current.cancelled) return;
        }

        if (password) {
            try {
                progressStatus.textContent = 'Encrypting with quantum-safe encryption...';

                const fileBuffer = await fileToUpload.arrayBuffer();

                const encryptedBuffer = await E2ECrypto.encrypt(fileBuffer, password, (status) => {
                    if (!current.cancelled) progressStatus.textContent = status;
                });

                fileName = fileName + '.e2e';
                fileToUpload = new File([encryptedBuffer], fileName, { type: 'application/octet-stream' });
                current.clientEncrypted = true;
            } catch (err) {
                giveUp('Encryption failed: ' + err.message);
                return;
            }
            if (current.cancelled) return;
        }

        current.file = fileToUpload;
        current.fileName = fileName;
        runUpload(current);
    });

    // Sends the prepared file and shows its link, or says what went wrong. "Try again" calls
    // it once more, with whatever the server already has of a chunked upload.
    async function runUpload(current) {
        current.controller = new AbortController();
        retryUploadBtn.classList.add('hidden');
        progressStatus.textContent = current.clientEncrypted ? 'Uploading encrypted file...' : 'Uploading...';

        try {
            const response = current.file.size > CHUNK_THRESHOLD
                ? await uploadChunked(current)
                : await uploadSingle(current);

            if (current.cancelled) {
                // Cancelled while the server was already storing the file: take it back
                fetch(`/api/file/${response.fileId}?token=${encodeURIComponent(response.deleteToken)}`,
                    { method: 'DELETE' }).catch(() => {});
                return;
            }
            job = null;
            showResult(response, current.clientEncrypted);
        } catch (err) {
            if (current.cancelled) return;
            if (err.resumable) {
                offerRetry(current, err.message);
                return;
            }
            job = null;
            discardSession(current);
            failUpload(err.message, err.blocked);
        }
    }

    function showResult(response, clientEncrypted) {
        uploadProgress.classList.add('hidden');
        const fullUrl = window.location.origin + response.downloadUrl;
        downloadLink.value = fullUrl;
        generateQRCode(fullUrl);
        // Show delete button if token is available
        if (response.deleteToken && copyDeleteBtn) {
            deleteLink.value = `${window.location.origin}/delete/${response.fileId}?token=${response.deleteToken}`;
            copyDeleteBtn.classList.remove('hidden');
        }
        showUploadHash(response.sha256, clientEncrypted);
        uploadResult.classList.remove('hidden');
    }

    // The upload stopped, but nothing is lost: the file stays ready in the page, and the
    // server keeps the chunks it has for an hour.
    function offerRetry(current, message) {
        const session = current.session;
        progressStatus.textContent = session && session.done.size > 0
            ? `${message} ${session.done.size} of ${session.totalChunks} parts are already on the server.`
            : message;
        progressSpeed.textContent = '';
        progressEta.textContent = '';
        retryUploadBtn.classList.remove('hidden');
    }

    retryUploadBtn.addEventListener('click', async () => {
        const current = job;
        if (!current) return;
        retryUploadBtn.classList.add('hidden');
        progressStatus.textContent = 'Reconnecting...';

        if (current.session) {
            // The server forgets an upload after an hour without a chunk, and does not know it
            // from another address. Not reachable is not forgotten: then the chunks are tried.
            const forgotten = await fetch(`/api/upload/progress/${current.session.uploadId}`)
                .then(response => response.status === 404, () => false);
            if (current.cancelled) return;
            if (forgotten && current.session.completing) {
                // It was asked to store the file and its answer never arrived: it may well have
                // stored it. Sending everything again unasked could do that over and over.
                job = null;
                failUpload('The file was sent, but the server\'s answer got lost, so there is no link for it. Please upload it again.');
                return;
            }
            if (forgotten) current.session = null;
        }
        runUpload(current);
    });

    cancelUploadBtn.addEventListener('click', () => {
        const current = job;
        if (!current) return;
        job = null;
        current.cancelled = true;
        current.controller.abort();
        discardSession(current);
        uploadProgress.classList.add('hidden');
        uploadOptions.classList.remove('hidden');
    });

    // Leaving the page ends an upload that is on its way or waiting to be continued
    window.addEventListener('beforeunload', (e) => {
        if (job) {
            e.preventDefault();
            e.returnValue = '';
        }
    });

    // Without this the server keeps the chunks until the upload times out
    function discardSession(current) {
        if (!current.session) return;
        fetch(`/api/upload/cancel/${current.session.uploadId}`, { method: 'DELETE' }).catch(() => {});
        current.session = null;
    }

    function connectionLost() {
        const failure = new Error('The connection to the server was lost.');
        failure.resumable = true;
        return failure;
    }

    // One request of an upload. What it throws is resumable when the connection or the server
    // failed, which passes, and final when the server refused, which asking again does not change.
    async function send(url, init, fallbackMessage) {
        let response;
        try {
            response = await fetch(url, init);
        } catch (err) {
            if (init.signal && init.signal.aborted) throw err;
            throw connectionLost();
        }
        if (response.ok) {
            return await response.json();
        }
        const data = await response.json().catch(() => ({}));
        const failure = new Error(data.error || data.message || fallbackMessage);
        failure.blocked = data.blocked;
        failure.status = response.status;
        failure.resumable = response.status >= 500 || response.status === 408;
        throw failure;
    }

    function pause(ms, signal) {
        return new Promise((resolve, reject) => {
            const timer = setTimeout(resolve, ms);
            signal.addEventListener('abort', () => {
                clearTimeout(timer);
                reject(new DOMException('Upload stopped', 'AbortError'));
            }, { once: true });
        });
    }

    async function csrfToken(signal) {
        return (await send('/api/csrf-token', { signal }, 'Security error. Please refresh the page.')).token;
    }

    function appendOptions(body, current) {
        const { maxDownloads, storageTime, note, burnAfterReading, zeroKnowledge } = current.options;
        if (current.clientEncrypted) body.append('clientEncrypted', 'true');
        if (zeroKnowledge) body.append('zeroKnowledge', 'true');
        if (maxDownloads) body.append('maxDownloads', maxDownloads);
        if (storageTime) body.append('storageTime', storageTime);
        if (note) body.append('note', note);
        if (burnAfterReading) body.append('burnAfterReading', 'true');
    }

    // A file small enough for one request. XMLHttpRequest, because fetch reports no upload progress.
    async function uploadSingle(current) {
        const signal = current.controller.signal;
        const formData = new FormData();
        formData.append('file', current.file, current.fileName);
        formData.append('csrfToken', await csrfToken(signal));
        appendOptions(formData, current);

        // Start tracking upload
        uploadStartTime = Date.now();
        lastBytesLoaded = 0;

        return new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            signal.addEventListener('abort', () => xhr.abort(), { once: true });

            xhr.upload.addEventListener('progress', (e) => {
                if (e.lengthComputable) {
                    const uploadPercent = Math.round((e.loaded / e.total) * 100);
                    const displayPercent = current.multiple ? 50 + Math.round(uploadPercent * 0.5) : uploadPercent;
                    progressFill.style.width = displayPercent + '%';
                    progressText.textContent = displayPercent + '%';
                    // Update speed and ETA
                    updateProgressStats(e.loaded, e.total);
                }
            });

            xhr.addEventListener('load', () => {
                let body = {};
                try {
                    body = JSON.parse(xhr.responseText);
                } catch (e) {
                    // Not JSON, such as an error page of the proxy: the generic message has to do
                }
                if (xhr.status === 200) {
                    resolve(body);
                    return;
                }
                const failure = new Error(body.message || 'Upload failed');
                failure.blocked = body.blocked;
                failure.resumable = xhr.status >= 500 || xhr.status === 408;
                reject(failure);
            });
            xhr.addEventListener('error', () => reject(connectionLost()));
            xhr.addEventListener('abort', () => reject(new DOMException('Upload stopped', 'AbortError')));

            xhr.open('POST', '/api/upload');
            xhr.send(formData);
        });
    }

    copyLinkBtn.addEventListener('click', () => {
        navigator.clipboard.writeText(downloadLink.value).then(() => {
            const icon = copyLinkBtn.querySelector('i');
            icon.className = 'fa-solid fa-check';
            copyLinkBtn.classList.add('copy-success');
            showNotification('Link copied!');
            setTimeout(() => {
                icon.className = 'fa-solid fa-copy';
                copyLinkBtn.classList.remove('copy-success');
            }, 1500);
        });
    });

    // Copy delete link
    if (copyDeleteBtn) {
        copyDeleteBtn.addEventListener('click', () => {
            navigator.clipboard.writeText(deleteLink.value).then(() => {
                const icon = copyDeleteBtn.querySelector('i');
                const originalIcon = icon.className;
                icon.className = 'fa-solid fa-check text-emerald-400';
                showNotification('Delete link copied! Save it somewhere safe.');
                setTimeout(() => {
                    icon.className = originalIcon;
                }, 2000);
            });
        });
    }

    uploadAnotherBtn.addEventListener('click', () => {
        uploadResult.classList.add('hidden');
        resetUpload();
    });

    function resetUpload() {
        selectedFiles = [];
        pendingTextFile = null;
        fileInput.value = '';
        document.getElementById('password').value = '';
        document.getElementById('maxDownloads').value = '';
        document.getElementById('storageTime').value = '7d';
        document.getElementById('note').value = '';
        if (strengthIndicator) strengthIndicator.classList.add('hidden');
        uploadOptions.classList.add('hidden');
        uploadProgress.classList.add('hidden');
        uploadSection.classList.remove('hidden');
        progressFill.style.width = '0%';
        progressText.textContent = '0%';
        progressStatus.textContent = 'Preparing...';
        if (progressSpeed) progressSpeed.textContent = '';
        if (progressEta) progressEta.textContent = '';
        uploadStartTime = 0;
        lastBytesLoaded = 0;
        fileListSingle.classList.remove('hidden');
        fileListMultiple.classList.add('hidden');
        const fileTypeIcon = document.getElementById('fileTypeIcon');
        if (fileTypeIcon) fileTypeIcon.className = 'fa-solid fa-file text-lg opacity-40';
        // Reset delete button
        if (copyDeleteBtn) {
            copyDeleteBtn.classList.add('hidden');
        }
        document.getElementById('uploadShaRow').classList.add('hidden');
        // Clear QR code
        if (qrCodeContainer) {
            qrCodeContainer.innerHTML = '';
        }
        qrCode = null;
        // Reset checkboxes
        const burnAfterReadingCheckbox = document.getElementById('burnAfterReading');
        if (burnAfterReadingCheckbox) burnAfterReadingCheckbox.checked = false;
        syncZeroKnowledge();
        uploadError.classList.add('hidden');
        pendingUploadConfirmed = false;
        hideSnippetChoiceModal();
    }

    function formatFileSize(bytes) {
        if (bytes === 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    function formatSpeed(bytesPerSecond) {
        if (bytesPerSecond === 0) return '0 B/s';
        const k = 1024;
        const sizes = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
        const i = Math.floor(Math.log(bytesPerSecond) / Math.log(k));
        return parseFloat((bytesPerSecond / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    function formatEta(seconds) {
        if (!seconds || seconds === Infinity || seconds < 0) return '';
        if (seconds < 60) return `${Math.ceil(seconds)}s remaining`;
        if (seconds < 3600) {
            const mins = Math.floor(seconds / 60);
            const secs = Math.ceil(seconds % 60);
            return `${mins}m ${secs}s remaining`;
        }
        const hours = Math.floor(seconds / 3600);
        const mins = Math.floor((seconds % 3600) / 60);
        return `${hours}h ${mins}m remaining`;
    }

    function updateProgressStats(loaded, total) {
        const now = Date.now();
        const elapsed = (now - uploadStartTime) / 1000; // seconds

        if (elapsed > 0 && loaded > 0) {
            // Calculate average speed
            const avgSpeed = loaded / elapsed;

            // Calculate ETA
            const remaining = total - loaded;
            const eta = remaining / avgSpeed;

            if (progressSpeed) progressSpeed.textContent = formatSpeed(avgSpeed);
            if (progressEta) progressEta.textContent = formatEta(eta);
        }

        lastProgressUpdate = now;
        lastBytesLoaded = loaded;
    }

    function showNotification(message) {
        const notification = document.createElement('div');
        notification.className = 'toast';
        notification.setAttribute('role', 'status');
        notification.textContent = message;
        document.body.appendChild(notification);
        // Two seconds for "Link copied!", longer for what takes longer to read
        setTimeout(() => notification.remove(), Math.max(2000, 1000 + message.length * 50));
    }

    // Back to the options with the file and every setting as they were, and the reason in a
    // place where it stays until the next attempt
    function returnToOptions(message) {
        uploadProgress.classList.add('hidden');
        uploadOptions.classList.remove('hidden');
        uploadError.textContent = message;
        uploadError.classList.remove('hidden');
    }

    function failUpload(message, blocked) {
        if (blocked) {
            // The file itself is refused: nothing to try again with
            resetUpload();
            showBlockedNotice(blocked);
            return;
        }
        returnToOptions(message || 'Upload failed');
    }

    function showBlockedNotice(blocked) {
        document.getElementById('uploadBlockedHash').textContent = blocked.hash;
        // Shown as the server wrote it. blockedAt carries no zone, so new Date() would misread it.
        document.getElementById('uploadBlockedDate').textContent =
            blocked.blockedAt ? blocked.blockedAt.replace('T', ' ').slice(0, 16) : 'Unknown';
        document.getElementById('uploadBlockedReason').textContent = blocked.reason || 'Not specified';
        uploadBlocked.classList.remove('hidden');
    }

    function showUploadHash(sha256, encrypted) {
        if (!sha256) return;
        document.getElementById('uploadShaLabel').textContent = encrypted ? 'SHA-256 of the encrypted file' : 'SHA-256';
        document.getElementById('uploadSha').textContent = sha256;
        document.getElementById('uploadShaRow').classList.remove('hidden');
    }

    function generateQRCode(url) {
        // Clear previous QR code
        if (qrCodeContainer) {
            qrCodeContainer.innerHTML = '';
        }

        // Create new QR code with modern styling
        if (typeof QRCodeStyling !== 'undefined' && qrCodeContainer) {
            qrCode = new QRCodeStyling({
                width: 160,
                height: 160,
                type: "svg",
                data: url,
                dotsOptions: {
                    color: "#ffffff",
                    type: "rounded"
                },
                backgroundOptions: {
                    color: "transparent"
                },
                cornersSquareOptions: {
                    color: "#ffffff",
                    type: "extra-rounded"
                },
                cornersDotOptions: {
                    color: "#ffffff",
                    type: "dot"
                },
                imageOptions: {
                    crossOrigin: "anonymous",
                    margin: 0
                }
            });
            qrCode.append(qrCodeContainer);
        }
    }

    // A larger file, in chunks. The first call starts the upload on the server; a later one
    // ("Try again") finds it in current.session and only sends what is still missing.
    async function uploadChunked(current) {
        const file = current.file;
        const signal = current.controller.signal;

        if (!current.session) {
            const { chunkSize, parallelUploads } = await getServerChunkSettings();
            const totalChunks = Math.ceil(file.size / chunkSize);

            progressStatus.textContent = 'Initializing chunked upload...';

            const body = new FormData();
            body.append('fileName', file.name);
            body.append('totalSize', file.size);
            body.append('totalChunks', totalChunks);
            body.append('csrfToken', await csrfToken(signal));

            const { uploadId } = await send('/api/upload/init', { method: 'POST', body, signal },
                'Failed to initialize upload');

            current.session = {
                uploadId, chunkSize, parallelUploads, totalChunks,
                done: new Set(),        // indexes the server has confirmed
                bytesDone: 0,
                completing: false       // the server has been asked to store the file
            };
        }

        await sendMissingChunks(current);

        progressStatus.textContent = 'Finalizing upload...';
        progressSpeed.textContent = '';
        progressEta.textContent = '';

        const body = new FormData();
        body.append('uploadId', current.session.uploadId);
        appendOptions(body, current);
        current.session.completing = true;

        // Not stopped by Cancel: the server would store the file all the same, and nobody
        // would hold its link. runUpload deletes it again instead.
        return await send('/api/upload/complete', { method: 'POST', body }, 'Failed to complete upload');
    }

    // The chunks go out a few at a time. The server stores them independently and in any
    // order; sending them strictly one after the other left most of a fast connection idle,
    // waiting on each round trip.
    async function sendMissingChunks(current) {
        const session = current.session;
        const { uploadId, chunkSize, totalChunks, done } = session;
        const file = current.file;
        const signal = current.controller.signal;

        const missing = [];
        for (let index = 0; index < totalChunks; index++) {
            if (!done.has(index)) missing.push(index);
        }

        // Speed and time left are those of this run, not of the pause before it
        const bytesBefore = session.bytesDone;
        uploadStartTime = Date.now();
        lastBytesLoaded = 0;

        function paint() {
            const percent = done.size / totalChunks * 100;
            progressFill.style.width = percent + '%';
            progressText.textContent = Math.round(percent) + '%';
            progressStatus.textContent = `Uploading (${done.size}/${totalChunks} chunks)...`;
        }
        paint();

        async function sendChunk(index) {
            const start = index * chunkSize;
            const chunk = file.slice(start, Math.min(start + chunkSize, file.size));

            for (let attempt = 0; ; attempt++) {
                const body = new FormData();
                body.append('uploadId', uploadId);
                body.append('chunkIndex', index);
                body.append('chunk', chunk);
                try {
                    await send('/api/upload/chunk', { method: 'POST', body, signal }, 'Failed to upload chunk');
                    return chunk.size;
                } catch (err) {
                    if (signal.aborted) throw err;
                    // A lost connection or a busy server passes, so those get the whole minute.
                    // A refusal is tried twice more, as every failure used to be.
                    const passing = err.resumable || err.status === 429;
                    if (attempt >= (passing ? CHUNK_RETRY_WAITS.length : 2)) {
                        err.resumable = true;
                        throw err;
                    }
                    if (passing) progressStatus.textContent = 'Connection problem, trying again...';
                    await pause(CHUNK_RETRY_WAITS[attempt], signal);
                }
            }
        }

        let failure = null;

        async function worker() {
            while (failure === null && missing.length > 0) {
                const index = missing.shift();
                try {
                    session.bytesDone += await sendChunk(index);
                    done.add(index);
                    paint();
                    updateProgressStats(session.bytesDone - bytesBefore, file.size - bytesBefore);
                } catch (err) {
                    if (failure === null) {
                        failure = err;
                        // The other chunks need not each run into the same wall for a minute
                        current.controller.abort();
                    }
                }
            }
        }

        const workerCount = Math.min(session.parallelUploads, missing.length);
        const workers = [];
        for (let i = 0; i < workerCount; i++) {
            workers.push(worker());
        }
        await Promise.all(workers);

        if (failure !== null) throw failure;
    }

    // --- Legacy fork hash: send users to /paste page (handles its own prefill) ---
    if (window.location.hash === '#snippet-fork' || window.location.hash === '#snippet') {
        history.replaceState(null, '', '/');
        const legacyContent = (function() {
            try { return sessionStorage.getItem('tmp0_fork_content'); } catch (e) { return null; }
        })();
        if (legacyContent) {
            try {
                sessionStorage.setItem('tmp0_paste_content', legacyContent);
                sessionStorage.setItem('tmp0_paste_language', sessionStorage.getItem('tmp0_fork_language') || 'plain');
                sessionStorage.setItem('tmp0_paste_title', sessionStorage.getItem('tmp0_fork_title') || '');
                sessionStorage.removeItem('tmp0_fork_content');
                sessionStorage.removeItem('tmp0_fork_language');
                sessionStorage.removeItem('tmp0_fork_title');
            } catch (e) { /* ignore */ }
            window.location.href = '/paste';
        }
    }

    // --- localStorage: remember last upload settings ---
    function saveUploadSettings(storageTime, burnAfterReading, zeroKnowledge) {
        try {
            localStorage.setItem('tmp0_upload_settings', JSON.stringify({
                storageTime: storageTime,
                burnAfterReading: burnAfterReading,
                zeroKnowledge: zeroKnowledge
            }));
        } catch (e) { /* localStorage unavailable */ }
    }

    function restoreUploadSettings() {
        try {
            const saved = localStorage.getItem('tmp0_upload_settings');
            if (!saved) return;
            const settings = JSON.parse(saved);
            if (settings.storageTime) {
                const el = document.getElementById('storageTime');
                if (el) el.value = settings.storageTime;
            }
            if (settings.burnAfterReading) {
                const el = document.getElementById('burnAfterReading');
                if (el) el.checked = true;
            }
            // Applied by syncZeroKnowledge, and only once there is a password
            zeroKnowledgeWanted = !!settings.zeroKnowledge;
        } catch (e) { /* localStorage unavailable */ }
    }
});
