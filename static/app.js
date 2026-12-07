/* Small helpers shared by all pages (no inline scripts, for a strict CSP). */
document.querySelectorAll("[data-print]").forEach(function (b) {
  b.addEventListener("click", function () { window.print(); });
});


// Auto-submit filter form on change
document.addEventListener('DOMContentLoaded', function() {
  document.querySelectorAll('.auto-filter').forEach(function(el) {
    el.addEventListener('change', function() {
      this.closest('form').submit();
    });
  });
});

// Confirm dialog for delete forms
document.addEventListener('DOMContentLoaded', function() {
  document.querySelectorAll('form[data-confirm]').forEach(function(form) {
    form.addEventListener('submit', function(e) {
      if (!confirm(form.dataset.confirm)) e.preventDefault();
    });
  });
});
