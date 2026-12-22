// The avatar URL is stored at login, and Discord drops it once someone changes their picture, so
// it can 404 until their next login. The placeholder is inline so it cannot fail the same way.
var AVATAR_PLACEHOLDER = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E" +
    "%3Crect width='32' height='32' fill='%232a2a2a'/%3E%3Ccircle cx='16' cy='12' r='6' fill='%23777'/%3E" +
    "%3Cpath d='M4 32c0-8 5-12 12-12s12 4 12 12z' fill='%23777'/%3E%3C/svg%3E";

function useAvatarPlaceholder(img) {
    img.removeAttribute('data-avatar');
    img.src = AVATAR_PLACEHOLDER;
}

// Error events do not bubble, hence the capture phase
document.addEventListener('error', function(e) {
    if (e.target.matches && e.target.matches('img[data-avatar]')) {
        useAvatarPlaceholder(e.target);
    }
}, true);

// This script is deferred, so an image may have failed before the listener above existed
document.querySelectorAll('img[data-avatar]').forEach(function(img) {
    if (img.complete && img.naturalWidth === 0) {
        useAvatarPlaceholder(img);
    }
});

function openModal(modalId) {
    document.getElementById(modalId).classList.remove('hidden');
    document.body.style.overflow = 'hidden';
}

function closeModal(modalId) {
    document.getElementById(modalId).classList.add('hidden');
    document.body.style.overflow = '';
}

function closeAllModals() {
    document.querySelectorAll('.page-modal').forEach(modal => {
        modal.classList.add('hidden');
    });
    document.body.style.overflow = '';
}

document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeAllModals();
});

// Event delegation for all modal interactions (CSP-compliant, no inline handlers)
document.addEventListener('click', function(e) {
    // Open modal
    var btn = e.target.closest('[data-open-modal]');
    if (btn) {
        openModal(btn.getAttribute('data-open-modal'));
        return;
    }

    // Close modal (close buttons)
    var closeBtn = e.target.closest('[data-close-modal]');
    if (closeBtn) {
        var modalId = closeBtn.getAttribute('data-close-modal');
        if (modalId) {
            closeModal(modalId);
        } else {
            var parentModal = closeBtn.closest('.page-modal');
            if (parentModal) closeModal(parentModal.id);
        }
        return;
    }

    // Switch modal (close current, open target)
    var switchBtn = e.target.closest('[data-switch-modal]');
    if (switchBtn) {
        var currentModal = switchBtn.closest('.page-modal');
        if (currentModal) closeModal(currentModal.id);
        var target = switchBtn.getAttribute('data-switch-modal');
        setTimeout(function() { openModal(target); }, 200);
        return;
    }

    // Modal backdrop click (click directly on backdrop to close)
    var backdrop = e.target.closest('[data-modal-backdrop]');
    if (backdrop && e.target === backdrop) {
        var parentModal = backdrop.closest('.page-modal');
        if (parentModal) closeModal(parentModal.id);
        return;
    }

    // Jump to a section of the API reference; the dialog scrolls, not the page
    var jump = e.target.closest('[data-api-jump]');
    if (jump) {
        var section = document.getElementById(jump.getAttribute('data-api-jump'));
        if (section) section.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return;
    }

    // ShareX tab switching
    var sharexTab = e.target.closest('[data-sharex-tab]');
    if (sharexTab) {
        if (typeof setShareXConfigType === 'function') setShareXConfigType(sharexTab.getAttribute('data-sharex-tab'));
        return;
    }

    // Generic action dispatch
    var actionBtn = e.target.closest('[data-action]');
    if (actionBtn) {
        var action = actionBtn.getAttribute('data-action');
        if (action === 'download-sharex' && typeof downloadShareXConfig === 'function') downloadShareXConfig();
        return;
    }
});

// Note: Modal query parameter handling is done inline in HTML templates
// to ensure it runs immediately after modals.js loads
