/**
 * transfer.js - P2P file transfer using WebRTC DataChannel
 * Files transfer directly between browsers via WebRTC.
 * The server only handles signaling (SDP/ICE exchange).
 */
(function() {
    'use strict';

    // ==================== Configuration ====================

    var CHUNK_SIZE = 65536;          // 64KB per DataChannel message
    var BUFFER_THRESHOLD = 1048576;  // 1MB - pause sending when buffered amount exceeds this

    // ICE servers with TURN fallback for NAT traversal
    // STUN handles most cases, TURN provides relay when direct P2P fails
    // Configure TURN credentials via data attributes on the body element or use defaults
    var TURN_URL = document.body.dataset.turnUrl || '';
    var TURN_USER = document.body.dataset.turnUser || '';
    var TURN_PASS = document.body.dataset.turnPass || '';

    var ICE_SERVERS = [
        { urls: 'stun:stun.cloudflare.com:3478' }
    ];

    // Add TURN server if configured
    if (TURN_URL) {
        ICE_SERVERS.push({
            urls: TURN_URL,
            username: TURN_USER,
            credential: TURN_PASS
        });
        // Also add TURNS (TLS) variant if using standard TURN
        if (TURN_URL.startsWith('turn:')) {
            ICE_SERVERS.push({
                urls: TURN_URL.replace('turn:', 'turns:'),
                username: TURN_USER,
                credential: TURN_PASS
            });
        }
    }

    // ==================== State ====================

    var ws = null;
    var pc = null;
    var dataChannel = null;
    var selectedFile = null;
    var roomId = null;
    var isHost = false;
    var transferDone = false;
    var receivedChunks = [];
    var receivedSize = 0;
    var fileMetadata = null;
    var transferStartTime = 0;
    var speedSamples = [];

    // ==================== DOM Elements ====================

    var sendMode = document.getElementById('sendMode');
    var receiveMode = document.getElementById('receiveMode');
    var sendStep1 = document.getElementById('sendStep1');
    var sendStep2 = document.getElementById('sendStep2');
    var sendStep3 = document.getElementById('sendStep3');
    var sendError = document.getElementById('sendError');
    var dropZone = document.getElementById('dropZone');

    // ==================== Routing ====================

    // Check WebRTC support
    if (!window.RTCPeerConnection) {
        showError('Your browser does not support WebRTC. Please use Chrome, Firefox, Safari, or Edge.');
    }

    var hash = window.location.hash.substring(1);
    if (hash) {
        // Receiver mode - join room
        sendMode.classList.add('hidden');
        receiveMode.classList.remove('hidden');
        joinRoom(hash);
    }

    // ==================== Send Mode ====================

    var selectFileBtn = document.getElementById('selectFileBtn');
    var fileInput = document.getElementById('fileInput');

    selectFileBtn.addEventListener('click', function() { fileInput.click(); });

    fileInput.addEventListener('change', function() {
        if (fileInput.files.length > 0) {
            startSending(fileInput.files[0]);
        }
    });

    // Drag and drop
    var dragCounter = 0;

    document.addEventListener('dragenter', function(e) {
        e.preventDefault();
        dragCounter++;
        if (dragCounter === 1 && !hash) {
            dropZone.classList.remove('hidden');
        }
    });

    document.addEventListener('dragleave', function(e) {
        e.preventDefault();
        dragCounter--;
        if (dragCounter === 0) {
            dropZone.classList.add('hidden');
        }
    });

    document.addEventListener('dragover', function(e) { e.preventDefault(); });

    document.addEventListener('drop', function(e) {
        e.preventDefault();
        dragCounter = 0;
        dropZone.classList.add('hidden');
        if (e.dataTransfer.files.length > 0 && !hash) {
            startSending(e.dataTransfer.files[0]);
        }
    });

    function startSending(file) {
        selectedFile = file;

        // Show step 2
        sendStep1.classList.add('hidden');
        sendStep2.classList.remove('hidden');

        // Display file info
        document.getElementById('sendFileName').textContent = file.name;
        document.getElementById('sendFileSize').textContent = formatFileSize(file.size);
        document.getElementById('sendFileIcon').className = 'fa-solid ' + getFileTypeIcon(file.name) + ' text-lg opacity-40';

        // Connect to signaling and create room
        isHost = true;
        connectSignaling();
    }

    document.getElementById('cancelSendBtn').addEventListener('click', function() {
        transferDone = false;
        cleanup();
        sendStep2.classList.add('hidden');
        sendStep1.classList.remove('hidden');
        fileInput.value = '';
        selectedFile = null;
    });

    document.getElementById('sendAnotherBtn').addEventListener('click', function() {
        transferDone = false;
        cleanup();
        sendStep3.classList.add('hidden');
        sendStep1.classList.remove('hidden');
        fileInput.value = '';
        selectedFile = null;
    });

    document.getElementById('retryBtn').addEventListener('click', function() {
        transferDone = false;
        cleanup();
        sendError.classList.add('hidden');
        sendStep1.classList.remove('hidden');
        fileInput.value = '';
        selectedFile = null;
    });

    document.getElementById('copyLinkBtn').addEventListener('click', function() {
        var link = document.getElementById('transferLink').value;
        copyToClipboard(link, document.getElementById('copyLinkBtn'));
    });

    // ==================== Receive Mode ====================

    function joinRoom(id) {
        roomId = id;
        isHost = false;
        connectSignaling();
    }

    // ==================== WebSocket Signaling ====================

    function connectSignaling() {
        var protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        ws = new WebSocket(protocol + '//' + window.location.host + '/ws/transfer');

        ws.onopen = function() {
            if (isHost) {
                ws.send('CREATE');
            } else {
                ws.send('JOIN:' + roomId);
            }
        };

        ws.onmessage = function(e) {
            var data = e.data;
            var colonIndex = data.indexOf(':');
            var type = colonIndex > 0 ? data.substring(0, colonIndex) : data;
            var payload = colonIndex > 0 ? data.substring(colonIndex + 1) : '';

            switch (type) {
                case 'CREATED':
                    roomId = payload;
                    var link = window.location.origin + '/transfer#' + roomId;
                    document.getElementById('transferLink').value = link;
                    break;

                case 'JOINED':
                    // Receiver joined - start WebRTC as receiver
                    if (!isHost) {
                        document.getElementById('recvConnecting').querySelector('p').textContent = 'Connected, waiting for file...';
                    }
                    break;

                case 'PEER_JOINED':
                    // A peer joined our room - start WebRTC as host (sender)
                    startWebRTC(true);
                    break;

                case 'SIGNAL':
                    handleSignalingMessage(JSON.parse(payload));
                    break;

                case 'PEER_LEFT':
                    if (!sendStep3.classList.contains('hidden') || !document.getElementById('recvDone').classList.contains('hidden')) {
                        // Transfer was complete, ignore
                        return;
                    }
                    showError('Peer disconnected');
                    break;

                case 'ERROR':
                    showError(payload);
                    break;
            }
        };

        ws.onclose = function(e) {
            // Only show error if transfer isn't complete
            if (sendStep3.classList.contains('hidden') && document.getElementById('recvDone').classList.contains('hidden')) {
                if (sendStep2 && !sendStep2.classList.contains('hidden')) {
                    if (e.code === 1006) {
                        showError('Server connection lost unexpectedly. Check your internet connection.');
                    } else if (e.code === 1008) {
                        showError('Connection rejected by server. You may be rate-limited.');
                    } else {
                        showError('Connection to server closed.');
                    }
                }
            }
        };

        ws.onerror = function() {
            showError('Could not connect to server. Check your internet connection or try again later.');
        };
    }

    // ==================== WebRTC ====================

    function startWebRTC(initiator) {
        pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });

        pc.onicecandidate = function(e) {
            if (e.candidate) {
                sendSignal({ type: 'ice', candidate: e.candidate });
            }
        };

        pc.oniceconnectionstatechange = function() {
            var state = pc.iceConnectionState;
            if (state === 'failed' || state === 'disconnected') {
                // Only show error if transfer isn't done
                if (sendStep3.classList.contains('hidden') && document.getElementById('recvDone').classList.contains('hidden')) {
                    if (state === 'failed') {
                        showError('Connection failed. A firewall or NAT may be blocking direct P2P connections. Try a different network.');
                    } else {
                        showError('Peer disconnected unexpectedly. The other browser may have closed the tab or lost connection.');
                    }
                }
            }
        };

        if (initiator) {
            // Sender creates DataChannel
            dataChannel = pc.createDataChannel('filetransfer', {
                ordered: true
            });
            dataChannel.binaryType = 'arraybuffer';
            setupSenderDataChannel();

            pc.createOffer().then(function(offer) {
                return pc.setLocalDescription(offer);
            }).then(function() {
                sendSignal({ type: 'offer', sdp: pc.localDescription });
            });
        } else {
            // Receiver listens for DataChannel
            pc.ondatachannel = function(e) {
                dataChannel = e.channel;
                dataChannel.binaryType = 'arraybuffer';
                setupReceiverDataChannel();
            };
        }
    }

    function handleSignalingMessage(msg) {
        if (msg.type === 'offer') {
            if (!pc) startWebRTC(false);
            pc.setRemoteDescription(new RTCSessionDescription(msg.sdp)).then(function() {
                return pc.createAnswer();
            }).then(function(answer) {
                return pc.setLocalDescription(answer);
            }).then(function() {
                sendSignal({ type: 'answer', sdp: pc.localDescription });
            });
        } else if (msg.type === 'answer') {
            pc.setRemoteDescription(new RTCSessionDescription(msg.sdp));
        } else if (msg.type === 'ice') {
            if (pc) {
                pc.addIceCandidate(new RTCIceCandidate(msg.candidate));
            }
        }
    }

    function sendSignal(data) {
        if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send('SIGNAL:' + JSON.stringify(data));
        }
    }

    // ==================== Sender DataChannel ====================

    function setupSenderDataChannel() {
        dataChannel.onopen = function() {
            // Show connected state
            document.getElementById('waitingForPeer').classList.add('hidden');
            document.getElementById('peerConnected').classList.remove('hidden');

            // Send file metadata first as JSON
            var meta = JSON.stringify({
                name: selectedFile.name,
                size: selectedFile.size,
                type: selectedFile.type
            });
            dataChannel.send(meta);

            // Start sending file chunks
            transferStartTime = Date.now();
            sendFileChunks();
        };

        dataChannel.onerror = function(e) {
            if (!transferDone) {
                var detail = (e && e.error && e.error.message) ? ': ' + e.error.message : '';
                showError('Data transfer error' + detail + '. Try refreshing and reconnecting.');
            }
        };
    }

    function sendFileChunks() {
        var offset = 0;
        var reader = new FileReader();
        var totalSize = selectedFile.size;

        function readNextChunk() {
            if (offset >= totalSize) {
                // All chunks sent - send END marker
                dataChannel.send('__END__');
                // DataChannel is ordered + reliable (SCTP). If send() didn't throw,
                // the data will be delivered. Show success immediately.
                transferComplete();
                return;
            }

            // Flow control - wait if buffer is full
            if (dataChannel.bufferedAmount > BUFFER_THRESHOLD) {
                setTimeout(readNextChunk, 50);
                return;
            }

            var end = Math.min(offset + CHUNK_SIZE, totalSize);
            var slice = selectedFile.slice(offset, end);
            reader.readAsArrayBuffer(slice);
        }

        reader.onload = function(e) {
            try {
                dataChannel.send(e.target.result);
                offset += e.target.result.byteLength;

                // Update progress
                var percent = Math.round((offset / totalSize) * 100);
                document.getElementById('sendProgressFill').style.width = percent + '%';
                document.getElementById('sendProgressText').textContent = percent + '%';
                document.getElementById('sendTransferStatus').textContent = 'Sending ' + formatFileSize(offset) + ' / ' + formatFileSize(totalSize);

                // Speed calculation
                var elapsed = (Date.now() - transferStartTime) / 1000;
                if (elapsed > 0) {
                    var speed = offset / elapsed;
                    document.getElementById('sendSpeed').textContent = formatFileSize(speed) + '/s';
                }

                readNextChunk();
            } catch (err) {
                showError('Transfer error: ' + err.message);
            }
        };

        reader.onerror = function() {
            showError('Failed to read file');
        };

        readNextChunk();
    }

    // ==================== Receiver DataChannel ====================

    function setupReceiverDataChannel() {
        var gotMetadata = false;

        dataChannel.onopen = function() {
            document.getElementById('recvConnecting').classList.add('hidden');
            document.getElementById('recvProgress').classList.remove('hidden');
        };

        dataChannel.onmessage = function(e) {
            if (!gotMetadata) {
                // First message is metadata JSON
                try {
                    fileMetadata = JSON.parse(e.data);
                    gotMetadata = true;

                    document.getElementById('recvFileName').textContent = fileMetadata.name;
                    document.getElementById('recvFileSize').textContent = formatFileSize(fileMetadata.size);
                    document.getElementById('recvFileIcon').className = 'fa-solid ' + getFileTypeIcon(fileMetadata.name) + ' text-lg opacity-40';

                    transferStartTime = Date.now();
                } catch (err) {
                    showError('Invalid file metadata');
                }
                return;
            }

            // Check for END marker
            if (typeof e.data === 'string' && e.data === '__END__') {
                transferComplete();
                return;
            }

            // File chunk (ArrayBuffer)
            receivedChunks.push(e.data);
            receivedSize += e.data.byteLength;

            // Update progress
            if (fileMetadata) {
                var percent = Math.round((receivedSize / fileMetadata.size) * 100);
                document.getElementById('recvProgressFill').style.width = percent + '%';
                document.getElementById('recvProgressText').textContent = percent + '%';
                document.getElementById('recvStatus').textContent = 'Receiving ' + formatFileSize(receivedSize) + ' / ' + formatFileSize(fileMetadata.size);

                var elapsed = (Date.now() - transferStartTime) / 1000;
                if (elapsed > 0) {
                    var speed = receivedSize / elapsed;
                    document.getElementById('recvSpeed').textContent = formatFileSize(speed) + '/s';
                }
            }
        };

        dataChannel.onerror = function(e) {
            if (!transferDone) {
                var detail = (e && e.error && e.error.message) ? ': ' + e.error.message : '';
                showError('Data receive error' + detail + '. Try refreshing and reconnecting.');
            }
        };
    }

    function transferComplete() {
        if (transferDone) return;
        transferDone = true;

        // Sender side - delay cleanup to allow __END__ to reach receiver
        // pc.close() kills the transport immediately, so we must wait for
        // the buffered __END__ marker to be delivered first
        if (isHost) {
            sendStep2.classList.add('hidden');
            sendStep3.classList.remove('hidden');
            setTimeout(cleanup, 3000);
            return;
        }

        // Receiver side - assemble blob and create download link
        var blob = new Blob(receivedChunks, { type: fileMetadata.type || 'application/octet-stream' });
        var url = URL.createObjectURL(blob);

        document.getElementById('recvDoneFileName').textContent = fileMetadata.name + ' (' + formatFileSize(fileMetadata.size) + ')';

        var downloadLink = document.getElementById('recvDownloadLink');
        downloadLink.href = url;
        downloadLink.download = fileMetadata.name;

        document.getElementById('recvProgress').classList.add('hidden');
        document.getElementById('recvDone').classList.remove('hidden');

        cleanup();

        // Free chunks from memory (blob holds a copy)
        receivedChunks = [];
    }

    // ==================== Error Handling ====================

    function showError(message) {
        if (isHost || !hash) {
            // Sender error
            sendStep1.classList.add('hidden');
            sendStep2.classList.add('hidden');
            sendStep3.classList.add('hidden');
            sendError.classList.remove('hidden');
            document.getElementById('sendErrorMessage').textContent = message;
        } else {
            // Receiver error
            document.getElementById('recvConnecting').classList.add('hidden');
            document.getElementById('recvProgress').classList.add('hidden');
            document.getElementById('recvDone').classList.add('hidden');
            document.getElementById('recvError').classList.remove('hidden');
            document.getElementById('recvErrorMessage').textContent = message;
        }
        cleanup();
    }

    // ==================== Cleanup ====================

    function cleanup() {
        if (dataChannel) {
            try { dataChannel.close(); } catch (e) {}
            dataChannel = null;
        }
        if (pc) {
            try { pc.close(); } catch (e) {}
            pc = null;
        }
        if (ws) {
            try { ws.send('CLOSE'); } catch (e) {}
            try { ws.close(); } catch (e) {}
            ws = null;
        }
    }

    // ==================== Utility Functions ====================

    function formatFileSize(bytes) {
        if (!bytes || bytes === 0) return '0 B';
        var k = 1024;
        var sizes = ['B', 'KB', 'MB', 'GB'];
        var i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    function getFileTypeIcon(filename) {
        if (!filename) return 'fa-file';
        var ext = filename.split('.').pop().toLowerCase();
        var icons = {
            pdf: 'fa-file-pdf', doc: 'fa-file-word', docx: 'fa-file-word',
            xls: 'fa-file-excel', xlsx: 'fa-file-excel',
            ppt: 'fa-file-powerpoint', pptx: 'fa-file-powerpoint',
            zip: 'fa-file-zipper', rar: 'fa-file-zipper', '7z': 'fa-file-zipper',
            jpg: 'fa-file-image', jpeg: 'fa-file-image', png: 'fa-file-image', gif: 'fa-file-image', svg: 'fa-file-image', webp: 'fa-file-image',
            mp4: 'fa-file-video', mov: 'fa-file-video', avi: 'fa-file-video',
            mp3: 'fa-file-audio', wav: 'fa-file-audio', flac: 'fa-file-audio',
            js: 'fa-file-code', ts: 'fa-file-code', py: 'fa-file-code', java: 'fa-file-code',
            html: 'fa-file-code', css: 'fa-file-code', json: 'fa-file-code',
            txt: 'fa-file-lines', log: 'fa-file-lines', md: 'fa-file-lines', csv: 'fa-file-lines'
        };
        return icons[ext] || 'fa-file';
    }

    function copyToClipboard(text, btn) {
        navigator.clipboard.writeText(text).then(function() {
            var original = btn.innerHTML;
            btn.innerHTML = '<i class="fa-solid fa-check text-sm"></i>';
            btn.classList.add('copy-success');
            setTimeout(function() {
                btn.innerHTML = original;
                btn.classList.remove('copy-success');
            }, 1500);
        }).catch(function() {
            prompt('Copy this link:', text);
        });
    }

    // Cleanup on page unload
    window.addEventListener('beforeunload', cleanup);

})();
