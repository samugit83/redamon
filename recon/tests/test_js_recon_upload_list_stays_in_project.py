"""An uploaded-file list read from the project row must name only files in the
project's own upload folder.

jsReconUploadedFiles is upload-managed (the settings PUT refuses it), but a project
import keeps every scalar column, and _load_uploaded_files joins each entry under
/data/js-recon-uploads/<project>/ with no containment check: `../<other>/x.js`
reads another project's upload, and an absolute entry reads any file of the recon
container.
"""
from pathlib import Path
from unittest import mock

from main_recon_modules import js_recon as jr


def _load(tmp_path, entries):
    real_path = Path
    root = tmp_path / "js-recon-uploads"

    def redirect(p):
        s = str(p)
        if s.startswith("/data/js-recon-uploads/"):
            return real_path(root / s[len("/data/js-recon-uploads/"):])
        return real_path(p)

    with mock.patch.object(jr, "Path", side_effect=redirect):
        return jr._load_uploaded_files({"JS_RECON_UPLOADED_FILES": entries}, "p-attacker")


def test_entries_outside_the_project_folder_are_never_read(tmp_path):
    root = tmp_path / "js-recon-uploads"
    (root / "p-attacker").mkdir(parents=True)
    (root / "p-attacker" / "own.js").write_text("var own = 1;\n")
    (root / "p-victim").mkdir()
    (root / "p-victim" / "app.js").write_text("var victimSecret = 'VICTIM-MARKER';\n")
    outside = tmp_path / "outside.txt"
    outside.write_text("CANARY=OUTSIDE-MARKER\n")

    loaded = _load(tmp_path, ["own.js", "../p-victim/app.js", str(outside)])
    contents = "".join(f["content"] for f in loaded)

    assert "var own = 1;" in contents
    assert "VICTIM-MARKER" not in contents, "read another project's upload"
    assert "OUTSIDE-MARKER" not in contents, "read a file outside the upload volume"
