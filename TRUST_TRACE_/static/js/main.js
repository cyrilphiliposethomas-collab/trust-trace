document.addEventListener("DOMContentLoaded", () => {
    const forms = document.querySelectorAll("form.scan-form");
    forms.forEach(form => {
        form.addEventListener("submit", () => {
            const btn = form.querySelector("button[type='submit']");
            if (btn) {
                btn.disabled = true;
                btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Tracing Threat Indicators...';
            }
        });
    });
});
