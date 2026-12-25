document.addEventListener('DOMContentLoaded', function () {
    // Theme Management
    const themeToggle = document.getElementById('theme-toggle');
    const setTheme = (theme) => {
        document.documentElement.setAttribute('data-theme', theme);
        localStorage.setItem('theme', theme);
        if (themeToggle) {
            themeToggle.innerHTML = theme === 'dark' ?
                '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/></svg>' :
                '<svg class="icon" viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
        }
    };

    if (themeToggle) {
        themeToggle.addEventListener('click', () => {
            const current = document.documentElement.getAttribute('data-theme');
            setTheme(current === 'dark' ? 'light' : 'dark');
        });
    }
    setTheme(localStorage.getItem('theme') || 'dark');

    // PIN Input Logic
    const boxes = document.querySelectorAll('.pin-box');
    const pinField = document.getElementById('pin');
    if (boxes.length > 0 && pinField) {
        const syncPin = () => {
            pinField.value = Array.from(boxes, box => box.value).join('');
        };

        boxes.forEach((box, idx) => {
            box.addEventListener('input', function () {
                this.value = this.value.replace(/[^A-Za-z0-9]/g, '').slice(-1);
                syncPin();
                if (this.value && idx < boxes.length - 1) {
                    boxes[idx + 1].focus();
                }
            });
            box.addEventListener('keydown', function (e) {
                if (e.key === 'Backspace' && !this.value && idx > 0) {
                    e.preventDefault();
                    boxes[idx - 1].focus();
                    boxes[idx - 1].value = '';
                    syncPin();
                } else if (e.key === 'ArrowLeft' && idx > 0) {
                    e.preventDefault();
                    boxes[idx - 1].focus();
                } else if (e.key === 'ArrowRight' && idx < boxes.length - 1) {
                    e.preventDefault();
                    boxes[idx + 1].focus();
                }
            });
            box.addEventListener('paste', function (e) {
                const pasted = e.clipboardData?.getData('text').replace(/\s/g, '') || '';
                if (!/^[A-Za-z0-9]{5}$/.test(pasted)) return;
                e.preventDefault();
                Array.from(pasted).forEach((character, characterIndex) => {
                    boxes[characterIndex].value = character;
                });
                syncPin();
                boxes[boxes.length - 1].focus();
            });
            box.addEventListener('blur', function () {
                syncPin();
            });
        });
    }

    // Keep the advertised lifetime range aligned with the selected unit.
    const expiration = document.getElementById('exp');
    const expirationUnit = document.getElementById('exp_unit');
    const expirationHelp = document.getElementById('expiration-help');
    if (expiration && expirationUnit && expirationHelp) {
        const updateExpirationLimit = () => {
            const hoursSelected = expirationUnit.value === 'hours';
            const max = hoursSelected ? 24 : 1440;
            expiration.max = String(max);
            expiration.setCustomValidity(
                Number(expiration.value) > max ? `Maximum is ${max} ${hoursSelected ? 'hours' : 'minutes'}.` : ''
            );
            if (Number(expiration.value) > max) {
                expiration.setAttribute('aria-invalid', 'true');
                expirationHelp.textContent = `Maximum is ${max} ${hoursSelected ? 'hours' : 'minutes'}; reduce the value to continue.`;
            } else {
                expiration.removeAttribute('aria-invalid');
                expirationHelp.textContent = hoursSelected
                    ? 'Maximum: 24 hours.'
                    : 'Maximum: 1440 minutes (24 hours).';
            }
        };
        expirationUnit.addEventListener('change', updateExpirationLimit);
        expiration.addEventListener('input', updateExpirationLimit);
        updateExpirationLimit();
    }

    // Validate file limits before submission and announce the selected files.
    const fileInput = document.getElementById('fileInputFiles');
    const fileList = document.getElementById('fileList');
    if (fileInput && fileList) {
        const maxFileCount = 5;
        const maxTotalBytes = 10 * 1024 * 1024;
        const maxTotalSize = '10.49 MB';
        const sizeFormatter = new Intl.NumberFormat('en', { maximumFractionDigits: 2 });
        const formatFileSize = (bytes) => {
            if (bytes >= 1000 * 1000) return `${sizeFormatter.format(bytes / (1000 * 1000))} MB`;
            if (bytes >= 1000) return `${sizeFormatter.format(bytes / 1000)} KB`;
            return `${bytes} B`;
        };

        fileInput.addEventListener('change', () => {
            fileList.replaceChildren();
            const files = Array.from(fileInput.files);
            const totalBytes = files.reduce((total, file) => total + file.size, 0);
            const errors = [];
            if (files.length > maxFileCount) errors.push(`Select no more than ${maxFileCount} files.`);
            if (totalBytes > maxTotalBytes) errors.push(`Combined file size must not exceed ${maxTotalSize}.`);

            const status = document.createElement('div');
            status.className = errors.length ? 'validation-message' : 'helper-text';
            status.textContent = errors.length
                ? errors.join(' ')
                : `${files.length} file${files.length === 1 ? '' : 's'} selected · ${formatFileSize(totalBytes)} of ${maxTotalSize}.`;
            fileList.appendChild(status);

            files.forEach(file => {
                const item = document.createElement('div');
                item.textContent = `${file.name} · ${formatFileSize(file.size)}`;
                fileList.appendChild(item);
            });

            fileInput.setCustomValidity(errors.join(' '));
            if (errors.length) fileInput.setAttribute('aria-invalid', 'true');
            else fileInput.removeAttribute('aria-invalid');
        });
    }

    // Unified Clipboard Handler
    window.copyToClipboard = function (elementId, feedbackId) {
        const element = document.getElementById(elementId);
        const feedback = document.getElementById(feedbackId);
        if (!element) return;
        const text = element.value || element.textContent;

        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(text).then(() => showFeedback(feedback));
        } else {
            // Fallback
            element.select();
            try {
                document.execCommand('copy');
                showFeedback(feedback);
            } catch (err) {
                console.error('Copy failed', err);
            }
        }
    };

    function showFeedback(el) {
        if (!el) return;
        el.style.display = 'inline';
        setTimeout(() => el.style.display = 'none', 2000);
    }

    // Event Delegation for Copy Buttons
    document.addEventListener('click', function (e) {
        const copyBtn = e.target.closest('.copy-btn');
        if (copyBtn) {
            const targetId = copyBtn.getAttribute('data-copy-target') || 'share-link';
            const feedbackId = copyBtn.getAttribute('data-copy-feedback') || 'link-feedback';
            copyToClipboard(targetId, feedbackId);
        }
    });

    // Font Size Management
    const setFontSize = (size) => {
        const clampedSize = Math.min(2, Math.max(0.7, Number(size.toFixed(1))));
        document.documentElement.style.setProperty('--font-size', clampedSize + 'rem');
        localStorage.setItem('fontSize', clampedSize);
    };
    const getFontSize = () => Math.min(2, Math.max(0.7, parseFloat(localStorage.getItem('fontSize')) || 1));

    const incBtn = document.getElementById('increase-font');
    const decBtn = document.getElementById('decrease-font');
    const resBtn = document.getElementById('reset-font');

    if (incBtn) incBtn.addEventListener('click', () => setFontSize(Math.min(getFontSize() + 0.1, 2)));
    if (decBtn) decBtn.addEventListener('click', () => setFontSize(Math.max(getFontSize() - 0.1, 0.7)));
    if (resBtn) resBtn.addEventListener('click', () => setFontSize(1));

    setFontSize(getFontSize());

});
