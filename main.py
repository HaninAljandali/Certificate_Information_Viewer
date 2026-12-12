"""Desktop GUI for inspecting X.509 certificate metadata."""

from datetime import datetime, timezone
import json
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from certificate_reader import (
    CertificateReadError,
    extract_certificate_info,
    load_certificate,
)

APP_TITLE = "X.509 Certificate Information Viewer"


class CertificateViewer(tk.Tk):
    """Main application window for viewing X.509 certificate fields."""

    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1080x760")
        self.minsize(860, 620)
        self.configure(bg="#fdf6f9")
        self.info = None
        self.file_path = None
        self._configure_style()
        self._build_ui()

    def _configure_style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "Treeview",
            background="#fff9fc",
            foreground="#3b1d2b",
            fieldbackground="#fff9fc",
            rowheight=30,
            borderwidth=0,
        )
        style.configure(
            "Treeview.Heading",
            background="#f3d5e4",
            foreground="#3b1d2b",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
        )
        style.map(
            "Treeview",
            background=[("selected", "#f7bfd8")],
            foreground=[("selected", "#2b121e")],
        )
        style.configure("TButton", font=("Segoe UI", 10, "bold"), padding=9)

    def _build_ui(self):
        header = tk.Frame(self, bg="#fdf6f9", padx=26, pady=20)
        header.pack(fill="x")
        tk.Label(
            header,
            text="CERTIFICATE INSPECTOR",
            bg="#fdf6f9",
            fg="#c94b7d",
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w")
        tk.Label(
            header,
            text=APP_TITLE,
            bg="#fdf6f9",
            fg="#3b1d2b",
            font=("Segoe UI", 22, "bold"),
        ).pack(anchor="w", pady=(4, 2))
        tk.Label(
            header,
            text="Read and inspect X.509 certificate fields locally",
            bg="#fdf6f9",
            fg="#7a5668",
            font=("Segoe UI", 10),
        ).pack(anchor="w")

        actions = tk.Frame(self, bg="#fae8f0", padx=20, pady=14)
        actions.pack(fill="x", padx=26)
        tk.Button(
            actions,
            text="Open Certificate",
            command=self.open_certificate,
            bg="#d65a8c",
            fg="white",
            activebackground="#bf4677",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=8,
        ).pack(side="left")
        tk.Button(
            actions,
            text="Export JSON Report",
            command=self.export_report,
            bg="#9d6b99",
            fg="white",
            activebackground="#875783",
            activeforeground="white",
            relief="flat",
            cursor="hand2",
            font=("Segoe UI", 10, "bold"),
            padx=14,
            pady=8,
        ).pack(side="left", padx=10)
        self.file_label = tk.Label(
            actions,
            text="No certificate selected",
            bg="#fae8f0",
            fg="#6e4b5c",
            font=("Segoe UI", 9),
        )
        self.file_label.pack(side="left", padx=12)

        status_frame = tk.Frame(self, bg="#fdf6f9", padx=26, pady=12)
        status_frame.pack(fill="x")
        tk.Label(
            status_frame,
            text="CERTIFICATE DATE STATUS",
            bg="#fdf6f9",
            fg="#8c6377",
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")
        self.status_label = tk.Label(
            status_frame,
            text="Waiting for a certificate",
            bg="#fdf6f9",
            fg="#4a2838",
            font=("Segoe UI", 15, "bold"),
        )
        self.status_label.pack(anchor="w", pady=(4, 0))

        body = tk.Frame(self, bg="#fdf6f9", padx=26, pady=4)
        body.pack(fill="both", expand=True)
        left = tk.Frame(body, bg="#fff9fc", highlightthickness=1, highlightbackground="#f0cfe0")
        left.pack(side="left", fill="both", expand=True)

        top_bar = tk.Frame(left, bg="#fff9fc")
        top_bar.pack(fill="x", padx=16, pady=(12, 8))
        tk.Label(
            top_bar,
            text="CERTIFICATE DETAILS",
            bg="#fff9fc",
            fg="#c94b7d",
            font=("Segoe UI", 10, "bold"),
        ).pack(side="left")
        tk.Label(
            top_bar,
            text="Double-click a row to copy its value",
            bg="#fff9fc",
            fg="#8c6377",
            font=("Segoe UI", 9),
        ).pack(side="right")

        table_frame = tk.Frame(left, bg="#fff9fc")
        table_frame.pack(fill="both", expand=True, padx=12, pady=(0, 12))

        columns = ("field", "value")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        self.tree.heading("field", text="FIELD")
        self.tree.heading("value", text="VALUE")
        self.tree.column("field", width=230, minwidth=170, anchor="w")
        self.tree.column("value", width=680, minwidth=320, anchor="w", stretch=True)

        yscroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        xscroll = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        self.tree.bind("<Double-1>", self._copy_selected_value)

        footer = tk.Frame(self, bg="#fdf6f9", padx=26, pady=12)
        footer.pack(fill="x")
        tk.Label(
            footer,
            text="Security note: date validity alone does not establish certificate trust.",
            bg="#fdf6f9",
            fg="#b84a78",
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")
        tk.Label(
            footer,
            text="All certificate parsing runs locally; no files are sent over the network.",
            bg="#fdf6f9",
            fg="#7a5668",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(4, 0))

    def open_certificate(self):
        """Prompt the user to select a certificate file and display its fields."""
        path = filedialog.askopenfilename(
            title="Select an X.509 certificate",
            filetypes=[
                ("Certificate files", "*.pem *.crt *.cer *.der"),
                ("All files", "*.*"),
            ],
        )
        if not path:
            return
        try:
            cert = load_certificate(path)
            self.info = extract_certificate_info(cert)
            self.file_path = path
            self.file_label.config(text=Path(path).name)
            self._show_info()
        except CertificateReadError as exc:
            messagebox.showerror("Certificate Error", str(exc))
        except Exception as exc:
            messagebox.showerror(
                "Unexpected Error",
                f"Could not inspect this certificate.\n\nDetails: {exc}",
            )

    def _show_info(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        if not self.info:
            return
        for key, value in self.info.items():
            self.tree.insert("", "end", values=(key, value))
        status = str(self.info.get("Date Status", "UNKNOWN"))
        color = "#1f7a4c" if status == "WITHIN DATE VALIDITY" else "#c93b4b"
        self.status_label.config(text=status, fg=color)

    def _copy_selected_value(self, _event):
        selected = self.tree.selection()
        if not selected:
            return
        values = self.tree.item(selected[0], "values")
        if len(values) >= 2:
            self.clipboard_clear()
            self.clipboard_append(str(values[1]))

    def export_report(self):
        """Export the currently loaded certificate summary to a JSON file."""
        if not self.info or not self.file_path:
            messagebox.showinfo(
                "Nothing to export",
                "Open a valid certificate before exporting a report.",
            )
            return
        path = filedialog.asksaveasfilename(
            title="Save certificate report",
            defaultextension=".json",
            filetypes=[("JSON report", "*.json")],
        )
        if not path:
            return
        report = {
            "application": APP_TITLE,
            "exported_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_file_name": Path(self.file_path).name,
            "certificate_information": self.info,
        }
        try:
            Path(path).write_text(
                json.dumps(report, indent=4, ensure_ascii=False),
                encoding="utf-8",
            )
            messagebox.showinfo("Export complete", f"Report saved successfully:\n{path}")
        except OSError as exc:
            messagebox.showerror("Export Error", f"Could not save the report:\n{exc}")


if __name__ == "__main__":
    CertificateViewer().mainloop()