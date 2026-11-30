"""Password Vault: a Tkinter desktop app on top of the encrypted vault in vault.py.

The window never touches encryption directly; it only calls the Vault class.
Run: python password_vault.py
"""
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import vault as vaultlib

DEFAULT_PATH = os.path.join(os.path.expanduser("~"), "my_vault.vault")
CLIPBOARD_SECONDS = 20          # Copied passwords are cleared from the clipboard after this
AUTO_LOCK_SECONDS = 300         # The vault locks itself after this much inactivity

BG, PANEL, CARD = "#15151F", "#20202E", "#2A2A3C"
TEXT, DIM, ACCENT = "#ECECF2", "#9898AC", "#7C6CFB"
GREEN, YELLOW, RED = "#4ADE80", "#FBBF24", "#F87171"


class App:
    def __init__(self, root):
        self.root = root
        self.vault = None
        self.path = DEFAULT_PATH
        self.current = None                 # Selected entry id
        self.clipboard_job = None
        self.lock_job = None
        self.show_password = tk.BooleanVar(value=False)

        root.title("Password Vault")
        root.geometry("1000x660")
        root.minsize(880, 560)
        root.configure(bg=BG)
        self._style()
        self.container = tk.Frame(root, bg=BG)
        self.container.pack(fill="both", expand=True)
        root.bind_all("<Any-KeyPress>", self._activity)
        root.bind_all("<Any-Button>", self._activity)
        self.show_lock()

    def _style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL,
                        font=("Segoe UI", 10), borderwidth=0)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Dim.TLabel", background=BG, foreground=DIM)
        style.configure("Card.TLabel", background=CARD, foreground=TEXT)
        style.configure("CardDim.TLabel", background=CARD, foreground=DIM)
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 20, "bold"))
        style.configure("TEntry", fieldbackground=PANEL, foreground=TEXT, insertcolor=TEXT, padding=6)
        style.configure("Card.TEntry", fieldbackground=PANEL, foreground=TEXT, insertcolor=TEXT, padding=6)
        style.configure("TButton", background=PANEL, foreground=TEXT, padding=(12, 7), borderwidth=0)
        style.map("TButton", background=[("active", "#33334A"), ("disabled", BG)],
                  foreground=[("disabled", "#55556A")])
        style.configure("Accent.TButton", background=ACCENT, foreground="white", font=("Segoe UI", 10, "bold"))
        style.map("Accent.TButton", background=[("active", "#6A58F0"), ("disabled", "#3A3550")])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT,
                        rowheight=30, borderwidth=0)
        style.configure("Treeview.Heading", background=CARD, foreground=DIM, font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", ACCENT)], foreground=[("selected", "white")])
        style.configure("TCheckbutton", background=CARD, foreground=DIM)
        style.map("TCheckbutton", background=[("active", CARD)])

    def clear(self):
        for child in self.container.winfo_children():
            child.destroy()

    # --- activity / auto-lock ---

    def _activity(self, _=None):
        if self.lock_job:
            self.root.after_cancel(self.lock_job)
        if self.vault:
            self.lock_job = self.root.after(AUTO_LOCK_SECONDS * 1000, self.lock)

    # --- lock screen ---

    def show_lock(self, message=""):
        self.vault = None
        self.clear()
        exists = os.path.exists(self.path)
        wrap = tk.Frame(self.container, bg=BG)
        wrap.place(relx=0.5, rely=0.5, anchor="center")
        tk.Label(wrap, text="🔒 Password Vault", bg=BG, fg=TEXT, font=("Segoe UI", 24, "bold")).pack(pady=(0, 4))
        subtitle = os.path.basename(self.path) if exists else "Create a new vault"
        tk.Label(wrap, text=subtitle, bg=BG, fg=DIM, font=("Segoe UI", 11)).pack(pady=(0, 20))

        form = tk.Frame(wrap, bg=BG)
        form.pack()
        tk.Label(form, text="Master password", bg=BG, fg=DIM).grid(row=0, column=0, sticky="w")
        pw1 = ttk.Entry(form, show="•", width=34, font=("Segoe UI", 11))
        pw1.grid(row=1, column=0, pady=(2, 10))
        pw1.focus_set()
        pw2 = None
        if not exists:
            tk.Label(form, text="Confirm master password", bg=BG, fg=DIM).grid(row=2, column=0, sticky="w")
            pw2 = ttk.Entry(form, show="•", width=34, font=("Segoe UI", 11))
            pw2.grid(row=3, column=0, pady=(2, 10))

        status = tk.Label(wrap, text=message, bg=BG, fg=RED if message else DIM, wraplength=320)
        status.pack(pady=(4, 10))

        def submit(_=None):
            if exists:
                self._unlock(pw1.get(), status)
            else:
                if pw1.get() != (pw2.get() if pw2 else ""):
                    status.config(text="The two passwords do not match.", fg=RED)
                    return
                if len(pw1.get()) < 4:
                    status.config(text="Use a longer master password.", fg=RED)
                    return
                self._create(pw1.get(), status)

        action = "Unlock" if exists else "Create vault"
        ttk.Button(wrap, text=action, style="Accent.TButton", command=submit).pack(fill="x")
        pw1.bind("<Return>", submit)
        if pw2:
            pw2.bind("<Return>", submit)

        switch = tk.Frame(wrap, bg=BG)
        switch.pack(pady=(16, 0))
        tk.Button(switch, text="Open another vault...", command=self.choose_open, bd=0, bg=BG, fg=DIM,
                  activebackground=BG, activeforeground=TEXT, cursor="hand2").pack(side="left")
        if not exists:
            pass
        else:
            tk.Button(switch, text="New vault...", command=self.choose_new, bd=0, bg=BG, fg=DIM,
                      activebackground=BG, activeforeground=TEXT, cursor="hand2").pack(side="left", padx=12)

        tk.Label(wrap, text="A learning project — for real passwords use Bitwarden, KeePass or 1Password.",
                 bg=BG, fg="#5A5A70", font=("Segoe UI", 8), wraplength=360).pack(pady=(24, 0))

    def _unlock(self, password, status):
        try:
            self.vault = vaultlib.Vault.open(self.path, password)
        except vaultlib.WrongPassword:
            status.config(text="Wrong master password.", fg=RED)
            return
        except (OSError, ValueError, KeyError) as error:
            status.config(text=f"Could not open the vault: {error}", fg=RED)
            return
        self.show_main()

    def _create(self, password, status):
        try:
            self.vault = vaultlib.Vault.create(self.path, password)
        except (OSError, ValueError, FileExistsError) as error:
            status.config(text=f"Could not create the vault: {error}", fg=RED)
            return
        self.show_main()

    def choose_open(self):
        path = filedialog.askopenfilename(title="Open vault", filetypes=[("Vault", "*.vault"), ("All", "*.*")])
        if path:
            self.path = path
            self.show_lock()

    def choose_new(self):
        path = filedialog.asksaveasfilename(title="New vault", defaultextension=".vault",
                                            filetypes=[("Vault", "*.vault")])
        if path:
            if os.path.exists(path):
                os.remove(path)         # asksaveasfilename already asked to overwrite
            self.path = path
            self.show_lock()

    def lock(self):
        if self.clipboard_job:
            self._clear_clipboard()
        self.show_lock("Vault locked.")

    # --- main screen ---

    def show_main(self):
        self.clear()
        self._activity()
        self._build_menu()
        self.current = None

        top = tk.Frame(self.container, bg=BG, padx=16, pady=12)
        top.pack(fill="x")
        tk.Label(top, text="🔒 Password Vault", bg=BG, fg=TEXT, font=("Segoe UI", 15, "bold")).pack(side="left")
        ttk.Button(top, text="Lock", command=self.lock).pack(side="right")
        ttk.Button(top, text="+  Add entry", style="Accent.TButton", command=self.add_entry).pack(side="right", padx=8)

        body = tk.Frame(self.container, bg=BG, padx=16)
        body.pack(fill="both", expand=True)

        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="both", expand=False)
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh_list())
        search = ttk.Entry(left, textvariable=self.search_var, width=34, font=("Segoe UI", 11))
        search.pack(fill="x", pady=(0, 8))
        search.insert(0, "")
        self._placeholder(search, "Search...")
        list_frame = tk.Frame(left, bg=BG)
        list_frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(list_frame, columns=("title", "user"), show="headings", height=18)
        self.tree.heading("title", text="TITLE")
        self.tree.heading("user", text="USERNAME")
        self.tree.column("title", width=200)
        self.tree.column("user", width=160)
        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        self.detail = tk.Frame(body, bg=CARD)
        self.detail.pack(side="left", fill="both", expand=True, padx=(16, 0), pady=(0, 16))
        self.show_placeholder_detail()

        self.status = tk.StringVar(value=f"{len(self.vault.entries)} entries  ·  {os.path.basename(self.path)}")
        bar = tk.Label(self.container, textvariable=self.status, bg=PANEL, fg=DIM, anchor="w", padx=16, pady=6)
        bar.pack(fill="x", side="bottom")
        self.refresh_list()

    def _build_menu(self):
        menu = tk.Menu(self.root)
        file_menu = tk.Menu(menu, tearoff=0)
        file_menu.add_command(label="Change master password...", command=self.change_master)
        file_menu.add_separator()
        file_menu.add_command(label="Import from CSV...", command=self.import_csv)
        file_menu.add_command(label="Export to CSV (unencrypted)...", command=self.export_csv)
        file_menu.add_separator()
        file_menu.add_command(label="Lock", command=self.lock)
        file_menu.add_command(label="Exit", command=self.root.destroy)
        menu.add_cascade(label="File", menu=file_menu)
        help_menu = tk.Menu(menu, tearoff=0)
        help_menu.add_command(label="About", command=self.about)
        menu.add_cascade(label="Help", menu=help_menu)
        self.root.config(menu=menu)

    def _placeholder(self, entry, text):
        entry.insert(0, text)
        entry.config(foreground=DIM)

        def focus_in(_):
            if entry.get() == text:
                entry.delete(0, "end")
                entry.config(foreground=TEXT)

        def focus_out(_):
            if not entry.get():
                entry.insert(0, text)
                entry.config(foreground=DIM)

        entry.bind("<FocusIn>", focus_in)
        entry.bind("<FocusOut>", focus_out)

    def refresh_list(self):
        if not self.vault or not hasattr(self, "tree") or not self.tree.winfo_exists():
            return                      # The search box trace can fire after the vault is locked
        query = self.search_var.get()
        if query == "Search...":
            query = ""
        self.tree.delete(*self.tree.get_children())
        for entry in sorted(self.vault.search(query), key=lambda e: e.title.lower()):
            self.tree.insert("", "end", iid=entry.id, values=(entry.title or "(no title)", entry.username))

    def on_select(self, _=None):
        selection = self.tree.selection()
        if selection:
            self.show_detail(self.vault.get(selection[0]))

    # --- detail / edit ---

    def show_placeholder_detail(self):
        for child in self.detail.winfo_children():
            child.destroy()
        tk.Label(self.detail, text="Select an entry, or add a new one.", bg=CARD, fg=DIM,
                 font=("Segoe UI", 11)).place(relx=0.5, rely=0.5, anchor="center")

    def add_entry(self):
        entry = self.vault.add(vaultlib.Entry(title="New entry"))
        self.vault.save()
        self.refresh_list()
        self.tree.selection_set(entry.id)
        self.tree.see(entry.id)
        self.show_detail(entry, focus_title=True)

    def show_detail(self, entry, focus_title=False):
        self.current = entry.id
        for child in self.detail.winfo_children():
            child.destroy()
        pad = {"padx": 20}
        fields = {}

        def row(label, value, r, show=None):
            tk.Label(self.detail, text=label, bg=CARD, fg=DIM, font=("Segoe UI", 9)).grid(
                row=r, column=0, sticky="w", pady=(10, 0), **pad)
            var = tk.StringVar(value=value)
            widget = ttk.Entry(self.detail, textvariable=var, style="Card.TEntry", width=40,
                               show=show, font=("Segoe UI", 11))
            widget.grid(row=r + 1, column=0, columnspan=3, sticky="ew", **pad)
            fields[label] = (var, widget)
            return var, widget

        self.detail.columnconfigure(0, weight=1)
        title_var, title_widget = row("Title", entry.title, 0)
        row("URL", entry.url, 2)
        row("Username", entry.username, 4)
        row("Email", entry.email, 6)

        tk.Label(self.detail, text="Password", bg=CARD, fg=DIM, font=("Segoe UI", 9)).grid(
            row=8, column=0, sticky="w", pady=(10, 0), **pad)
        pw_var = tk.StringVar(value=entry.password)
        pw_entry = ttk.Entry(self.detail, textvariable=pw_var, style="Card.TEntry",
                             show="" if self.show_password.get() else "•", font=("Segoe UI", 11))
        pw_entry.grid(row=9, column=0, sticky="ew", **pad)
        fields["Password"] = (pw_var, pw_entry)

        pw_buttons = tk.Frame(self.detail, bg=CARD)
        pw_buttons.grid(row=9, column=1, columnspan=2, sticky="e", padx=(0, 20))

        def toggle():
            self.show_password.set(not self.show_password.get())
            pw_entry.config(show="" if self.show_password.get() else "•")
            eye.config(text="🙈" if self.show_password.get() else "👁")

        eye = tk.Button(pw_buttons, text="🙈" if self.show_password.get() else "👁", command=toggle,
                        bd=0, bg=CARD, fg=TEXT, activebackground=CARD, cursor="hand2")
        eye.pack(side="left", padx=2)
        tk.Button(pw_buttons, text="⎘", command=lambda: self.copy(pw_var.get(), "Password"),
                  bd=0, bg=CARD, fg=TEXT, activebackground=CARD, cursor="hand2",
                  font=("Segoe UI", 12)).pack(side="left", padx=2)
        tk.Button(pw_buttons, text="⚙", command=lambda: self.open_generator(pw_var),
                  bd=0, bg=CARD, fg=TEXT, activebackground=CARD, cursor="hand2",
                  font=("Segoe UI", 12)).pack(side="left", padx=2)

        strength = tk.Label(self.detail, text="", bg=CARD, fg=DIM, font=("Segoe UI", 9))
        strength.grid(row=10, column=0, sticky="w", **pad)
        meter = ttk.Progressbar(self.detail, maximum=128, length=200)
        meter.grid(row=10, column=0, sticky="e", padx=20)

        def update_strength(*_):
            bits, label = vaultlib.password_strength(pw_var.get())
            meter["value"] = min(bits, 128)
            color = RED if bits < 60 else YELLOW if bits < 80 else GREEN
            strength.config(text=f"Strength: {label} (~{bits} bits)", fg=color)

        pw_var.trace_add("write", update_strength)
        update_strength()

        tk.Label(self.detail, text="Notes", bg=CARD, fg=DIM, font=("Segoe UI", 9)).grid(
            row=11, column=0, sticky="w", pady=(10, 0), **pad)
        notes = tk.Text(self.detail, height=3, bg=PANEL, fg=TEXT, insertbackground=TEXT, relief="flat",
                        font=("Segoe UI", 10), padx=6, pady=6, wrap="word")
        notes.insert("1.0", entry.notes)
        notes.grid(row=12, column=0, columnspan=3, sticky="ew", **pad)

        actions = tk.Frame(self.detail, bg=CARD)
        actions.grid(row=13, column=0, columnspan=3, sticky="ew", pady=16, **pad)

        def save():
            self.vault.update(entry.id, title=title_var.get(), url=fields["URL"][0].get(),
                              username=fields["Username"][0].get(), email=fields["Email"][0].get(),
                              password=pw_var.get(), notes=notes.get("1.0", "end").strip())
            self.vault.save()
            self.refresh_list()
            self.tree.selection_set(entry.id)
            self.status.set(f"Saved '{entry.title}'  ·  {len(self.vault.entries)} entries")

        def delete():
            if messagebox.askyesno("Delete entry", f"Delete '{entry.title}'? This cannot be undone."):
                self.vault.delete(entry.id)
                self.vault.save()
                self.refresh_list()
                self.show_placeholder_detail()
                self.status.set(f"{len(self.vault.entries)} entries")

        ttk.Button(actions, text="Save", style="Accent.TButton", command=save).pack(side="left")
        ttk.Button(actions, text="Copy username",
                   command=lambda: self.copy(fields["Username"][0].get(), "Username")).pack(side="left", padx=8)
        ttk.Button(actions, text="Delete", command=delete).pack(side="right")
        if focus_title:
            title_widget.focus_set()
            title_widget.select_range(0, "end")

    # --- clipboard ---

    def copy(self, value, what):
        if not value:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        if self.clipboard_job:
            self.root.after_cancel(self.clipboard_job)
        self._countdown(CLIPBOARD_SECONDS, what)

    def _countdown(self, seconds, what):
        if seconds <= 0:
            self._clear_clipboard()
            return
        self.status.set(f"{what} copied — clipboard clears in {seconds}s")
        self.clipboard_job = self.root.after(1000, lambda: self._countdown(seconds - 1, what))

    def _clear_clipboard(self):
        if self.clipboard_job:
            self.root.after_cancel(self.clipboard_job)
            self.clipboard_job = None
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append("")
        except tk.TclError:
            pass
        if self.vault:
            self.status.set(f"{len(self.vault.entries)} entries  ·  clipboard cleared")

    # --- generator ---

    def open_generator(self, target_var):
        win = tk.Toplevel(self.root)
        win.title("Generate password")
        win.configure(bg=CARD)
        win.transient(self.root)
        win.resizable(False, False)
        frame = tk.Frame(win, bg=CARD, padx=20, pady=20)
        frame.pack()
        result = tk.StringVar()
        out = ttk.Entry(frame, textvariable=result, width=34, font=("Consolas", 12))
        out.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 10))

        length = tk.IntVar(value=20)
        options = {name: tk.BooleanVar(value=default) for name, default in
                   [("Lowercase", True), ("Uppercase", True), ("Digits", True),
                    ("Symbols", True), ("Avoid look-alikes", True)]}

        tk.Label(frame, text="Length", bg=CARD, fg=DIM).grid(row=1, column=0, sticky="w")
        length_label = tk.Label(frame, text="20", bg=CARD, fg=TEXT)
        length_label.grid(row=1, column=1, sticky="e")
        scale = ttk.Scale(frame, from_=6, to=48, variable=length, orient="horizontal",
                          command=lambda v: length_label.config(text=str(int(float(v)))))
        scale.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 8))

        def make():
            try:
                pw = vaultlib.generate_password(
                    length=int(length.get()), lower=options["Lowercase"].get(),
                    upper=options["Uppercase"].get(), digits=options["Digits"].get(),
                    symbols=options["Symbols"].get(), avoid_ambiguous=options["Avoid look-alikes"].get())
                result.set(pw)
            except ValueError as error:
                result.set(str(error))

        for i, (name, var) in enumerate(options.items()):
            ttk.Checkbutton(frame, text=name, variable=var, command=make).grid(
                row=3 + i, column=0, columnspan=2, sticky="w")

        buttons = tk.Frame(frame, bg=CARD)
        buttons.grid(row=9, column=0, columnspan=2, pady=(12, 0), sticky="ew")
        ttk.Button(buttons, text="Regenerate", command=make).pack(side="left")

        def use():
            if result.get():
                target_var.set(result.get())
                win.destroy()

        ttk.Button(buttons, text="Use this", style="Accent.TButton", command=use).pack(side="right")
        make()

    # --- menu actions ---

    def change_master(self):
        win = tk.Toplevel(self.root)
        win.title("Change master password")
        win.configure(bg=CARD)
        win.transient(self.root)
        frame = tk.Frame(win, bg=CARD, padx=20, pady=20)
        frame.pack()
        tk.Label(frame, text="New master password", bg=CARD, fg=DIM).grid(row=0, column=0, sticky="w")
        pw1 = ttk.Entry(frame, show="•", width=30)
        pw1.grid(row=1, column=0, pady=(2, 8))
        tk.Label(frame, text="Confirm", bg=CARD, fg=DIM).grid(row=2, column=0, sticky="w")
        pw2 = ttk.Entry(frame, show="•", width=30)
        pw2.grid(row=3, column=0, pady=(2, 8))
        msg = tk.Label(frame, text="", bg=CARD, fg=RED)
        msg.grid(row=4, column=0)

        def apply():
            if pw1.get() != pw2.get():
                msg.config(text="The two passwords do not match.")
                return
            if len(pw1.get()) < 4:
                msg.config(text="Use a longer master password.")
                return
            self.vault.change_master_password(pw1.get())
            self.status.set("Master password changed.")
            win.destroy()

        ttk.Button(frame, text="Change", style="Accent.TButton", command=apply).grid(row=5, column=0, pady=(6, 0))

    def import_csv(self):
        path = filedialog.askopenfilename(title="Import CSV", filetypes=[("CSV", "*.csv"), ("All", "*.*")])
        if not path:
            return
        try:
            imported = vaultlib.import_csv(path)
        except (OSError, UnicodeDecodeError) as error:
            messagebox.showerror("Import failed", str(error))
            return
        for entry in imported:
            self.vault.add(entry)
        self.vault.save()
        self.refresh_list()
        self.status.set(f"Imported {len(imported)} entries  ·  {len(self.vault.entries)} total")

    def export_csv(self):
        if not messagebox.askyesno("Export unencrypted", (
                "This writes every password in plain text, with no encryption.\n\n"
                "Only do this to move into another manager, then delete the file.\n\nContinue?")):
            return
        path = filedialog.asksaveasfilename(title="Export CSV", defaultextension=".csv",
                                            filetypes=[("CSV", "*.csv")])
        if path:
            vaultlib.export_csv(path, self.vault.entries)
            self.status.set(f"Exported {len(self.vault.entries)} entries (unencrypted) — delete the file when done")

    def about(self):
        messagebox.showinfo("About", (
            "Password Vault\n\n"
            "A master password unlocks one encrypted file. The key is derived with "
            "scrypt and never stored; the entries are encrypted with Fernet.\n\n"
            "This is a learning project. For real passwords, use an audited manager "
            "like Bitwarden, KeePass or 1Password.\n\n"
            "Developed by: Devrim Savas Yilmaz"))


def run_gui():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    run_gui()
