// External file (not inline) because the Content Security Policy only allows script-src 'self'.
document.querySelectorAll("button[data-delete]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const name = btn.dataset.delete;
    if (!window.confirm("Delete " + name + "? This cannot be undone.")) return;
    const token = document.querySelector('meta[name="csrf-token"]').content;
    const res = await fetch("/file_delete/" + encodeURIComponent(name), {
      method: "DELETE",
      headers: { "X-CSRFToken": token },
      credentials: "same-origin",
    });
    if (res.ok) {
      btn.closest("tr").remove();
    } else {
      const body = await res.json().catch(() => ({}));
      window.alert(body.error || "Delete failed.");
    }
  });
});
