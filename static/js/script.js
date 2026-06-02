(function () {
    'use strict';

    const lines = [
        document.getElementById('boot-line-1'),
        document.getElementById('boot-line-2'),
        document.getElementById('boot-line-3'),
        document.getElementById('boot-line-4'),
        document.getElementById('boot-line-5'),
        document.getElementById('boot-line-6'),
    ];
    const inputArea = document.getElementById('input-area');
    const loadingArea = document.getElementById('loading-area');
    const outputArea = document.getElementById('output-area');
    const targetInput = document.getElementById('target-input');
    const generateBtn = document.getElementById('generate-btn');
    const guideOutput = document.getElementById('guide-output');
    const loadFill = document.getElementById('load-fill');
    const loadPct = document.getElementById('load-pct');
    const loadStatus = document.getElementById('load-status');
    const copyBtn = document.getElementById('copy-btn');
    const newScanBtn = document.getElementById('new-scan-btn');
    const terminalScreen = document.getElementById('terminal-screen');
    const statusTime = document.getElementById('status-time');

    const LOAD_STATUSES = [
        'Resolving target hostname...',
        'Establishing TCP connection...',
        'Fetching HTTP response headers...',
        'Analyzing server fingerprint...',
        'Detecting CMS & frameworks...',
        'Mapping attack surface...',
        'Correlating vulnerability data...',
        'Generating exploitation guide...',
        'Finalizing reconnaissance report...',
    ];

    let loadInterval = null;
    let statusIdx = 0;

    function getCSRF() {
        const m = document.cookie.match(/csrftoken=([^;]+)/);
        return m ? decodeURIComponent(m[1]) : '';
    }

    /* ── Boot sequence ── */
    function showLinesSequentially(index) {
        if (index >= lines.length) {
            inputArea.classList.remove('hidden');
            terminalScreen.scrollTop = terminalScreen.scrollHeight;
            setTimeout(function () { targetInput.focus(); }, 100);
            return;
        }
        lines[index].classList.remove('hidden');
        terminalScreen.scrollTop = terminalScreen.scrollHeight;
        setTimeout(function () { showLinesSequentially(index + 1); }, index === 4 ? 200 : 120);
    }

    /* ── Loading animation ── */
    function startLoading() {
        statusIdx = 0;
        inputArea.classList.add('hidden');
        loadingArea.classList.remove('hidden');
        outputArea.classList.add('hidden');
        generateBtn.disabled = true;

        loadFill.style.width = '0%';
        loadPct.textContent = '0%';
        loadStatus.textContent = LOAD_STATUSES[0];

        if (loadInterval) clearInterval(loadInterval);

        var progress = 0;
        loadInterval = setInterval(function () {
            progress += Math.random() * 4 + 1;
            if (progress > 95) progress = 95;
            loadFill.style.width = progress + '%';
            loadPct.textContent = Math.floor(progress) + '%';
            terminalScreen.scrollTop = terminalScreen.scrollHeight;
        }, 600);

        var statusInterval = setInterval(function () {
            statusIdx++;
            if (statusIdx < LOAD_STATUSES.length) {
                loadStatus.textContent = LOAD_STATUSES[statusIdx];
            }
            terminalScreen.scrollTop = terminalScreen.scrollHeight;
        }, 1100);

        return { progress: progress, statusInterval: statusInterval };
    }

    function stopLoading(intervalId, statusIntervalId) {
        if (loadInterval) clearInterval(loadInterval);
        if (statusIntervalId) clearInterval(statusIntervalId);
        loadInterval = null;

        loadFill.style.width = '100%';
        loadPct.textContent = '100%';
        generateBtn.disabled = false;
    }

    /* ── Typing effect ── */
    function typeText(element, text, speed) {
        speed = speed || 6;
        return new Promise(function (resolve) {
            element.textContent = '';
            var idx = 0;
            function type() {
                if (idx < text.length) {
                    var chunk = text.charAt(idx);
                    element.textContent += chunk;
                    idx++;
                    if (idx % 30 === 0) {
                        terminalScreen.scrollTop = terminalScreen.scrollHeight;
                    }
                    setTimeout(type, speed);
                } else {
                    terminalScreen.scrollTop = terminalScreen.scrollHeight;
                    resolve();
                }
            }
            type();
        });
    }

    /* ── Markdown to terminal HTML ── */
    function renderMd(md) {
        var html = md
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;');

        var lines = html.split('\n');
        var result = [];

        for (var i = 0; i < lines.length; i++) {
            var line = lines[i];

            if (/^╔[═╗]+$/.test(line) || /^╚[═╝]+$/.test(line)) {
                result.push('<span class="md-cyan">' + line + '</span>');
                continue;
            }
            if (/^║/.test(line)) {
                var colored = line.replace(
                    /PENTEST GUIDE GENERATOR|RECON REPORT|PHASE \d|TARGET INTELLIGENCE|PASSIVE|ACTIVE|VULNERABILITY DISCOVERY|TOOLBOX SUMMARY|FINAL NOTES/g,
                    function (m) { return '<span class="md-yellow">' + m + '</span>'; }
                );
                result.push('<span class="md-cyan">' + colored + '</span>');
                continue;
            }

            var processed = line
                .replace(/\*\*(.+?)\*\*/g, '<span class="md-bold">$1</span>')
                .replace(/`([^`]+)`/g, '<span class="md-green">$1</span>')
                .replace(/^#{3}\s+(.+)/, '<span class="md-heading">$1</span>')
                .replace(/^#{2}\s+(.+)/, '<span class="md-heading">$1</span>')
                .replace(/^#\s+(.+)/, '<span class="md-heading">$1</span>')
                .replace(/^---+/g, '<span class="md-hr">━━━━━━━━━━━━━━━</span>');

            result.push(processed);
        }
        return result.join('\n');
    }

    /* ── Generate guide ── */
    function generateGuide(target) {
        var loadState = startLoading();
        var sid = loadState.statusInterval;

        fetch('/generate/', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': getCSRF(),
            },
            body: JSON.stringify({ target: target }),
        })
        .then(function (r) { return r.json(); })
        .then(function (data) {
            stopLoading(null, sid);
            loadingArea.classList.add('hidden');
            outputArea.classList.remove('hidden');

            if (data.error) {
                guideOutput.innerHTML = '<span class="md-heading">[!] ERROR: ' + data.error + '</span>';
                terminalScreen.scrollTop = terminalScreen.scrollHeight;
                return;
            }

            var styled = renderMd(data.guide);
            typeText(guideOutput, styled, 5);
        })
        .catch(function (err) {
            stopLoading(null, sid);
            loadingArea.classList.add('hidden');
            outputArea.classList.remove('hidden');
            guideOutput.innerHTML = '<span class="md-heading">[!] NETWORK ERROR: ' + err.message + '</span>';
            terminalScreen.scrollTop = terminalScreen.scrollHeight;
        });
    }

    /* ── Event listeners ── */
    generateBtn.addEventListener('click', function () {
        var target = targetInput.value.trim();
        if (!target) {
            targetInput.focus();
            return;
        }
        generateGuide(target);
    });

    targetInput.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') {
            e.preventDefault();
            generateBtn.click();
        }
    });

    copyBtn.addEventListener('click', function () {
        var text = guideOutput.textContent;
        navigator.clipboard.writeText(text).then(function () {
            var orig = copyBtn.textContent;
            copyBtn.textContent = '[ COPIED! ]';
            setTimeout(function () { copyBtn.textContent = orig; }, 2000);
        }).catch(function () {
            var range = document.createRange();
            range.selectNode(guideOutput);
            window.getSelection().removeAllRanges();
            window.getSelection().addRange(range);
            document.execCommand('copy');
            window.getSelection().removeAllRanges();
            var orig = copyBtn.textContent;
            copyBtn.textContent = '[ COPIED! ]';
            setTimeout(function () { copyBtn.textContent = orig; }, 2000);
        });
    });

    newScanBtn.addEventListener('click', function () {
        outputArea.classList.add('hidden');
        guideOutput.textContent = '';
        targetInput.value = '';
        inputArea.classList.remove('hidden');
        targetInput.focus();
        terminalScreen.scrollTop = terminalScreen.scrollHeight;
    });

    /* ── Clock ── */
    function updateClock() {
        var d = new Date();
        statusTime.textContent =
            String(d.getHours()).padStart(2, '0') + ':' +
            String(d.getMinutes()).padStart(2, '0') + ':' +
            String(d.getSeconds()).padStart(2, '0');
    }
    updateClock();
    setInterval(updateClock, 1000);

    /* ── Matrix rain ── */
    (function () {
        var canvas = document.getElementById('matrix-canvas');
        var ctx = canvas.getContext('2d');
        var W, H, cols, drops;

        function resize() {
            W = canvas.width = window.innerWidth;
            H = canvas.height = window.innerHeight;
            cols = Math.floor(W / 13);
            drops = Array(cols).fill(1);
        }
        resize();
        window.addEventListener('resize', resize);

        var chars = 'アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン0123456789ABCDEF<>/{}[]|&^%$#@!';

        function draw() {
            ctx.fillStyle = 'rgba(5,5,5,0.05)';
            ctx.fillRect(0, 0, W, H);
            ctx.font = '13px monospace';

            for (var i = 0; i < drops.length; i++) {
                var ch = chars[Math.floor(Math.random() * chars.length)];
                var x = i * 13;
                var y = drops[i] * 13;
                ctx.fillStyle = y > H * 0.75 ? 'rgba(0,255,65,0.2)' : 'rgba(0,255,65,0.35)';
                ctx.fillText(ch, x, y);
                if (y > H && Math.random() > 0.975) drops[i] = 0;
                drops[i]++;
            }
        }

        setInterval(draw, 70);
    })();

    /* ── Start ── */
    showLinesSequentially(0);
})();
