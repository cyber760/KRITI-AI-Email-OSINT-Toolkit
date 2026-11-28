import tkinter as tk
from tkinter import ttk, messagebox
from dotenv import load_dotenv
from kriti_osint.analyzer import analyze
from kriti_osint.hibp import check_breach
from kriti_osint.ai_summary import offline_summary, online_summary
from kriti_osint.report import save_report

class KritiApp:
    def __init__(self, root):
        self.root = root
        self.root.title("KRITI AI - Email OSINT Toolkit")
        self.root.geometry("920x700")
        self.root.minsize(760, 580)
        self.data = None
        root.configure(bg="#101820")
        style = ttk.Style()
        try: style.theme_use("clam")
        except tk.TclError: pass
        style.configure("TFrame", background="#101820")
        style.configure("TLabel", background="#101820", foreground="#e8f1f2")
        style.configure("TButton", padding=8)
        style.configure("Title.TLabel", font=("Arial", 20, "bold"), foreground="#55e69b")
        frame = ttk.Frame(root, padding=18); frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="KRITI AI | EMAIL OSINT", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Passive public-data analysis for addresses you own or are authorized to assess.").pack(anchor="w", pady=(4,14))
        row = ttk.Frame(frame); row.pack(fill="x")
        self.email = tk.StringVar()
        ttk.Entry(row, textvariable=self.email, font=("Arial", 12)).pack(side="left", fill="x", expand=True, padx=(0,8))
        ttk.Button(row, text="Analyze", command=self.run_analysis).pack(side="left")
        self.authorized = tk.BooleanVar(value=False)
        ttk.Checkbutton(frame, text="I own this email address or have explicit authorization to check its breach exposure.", variable=self.authorized).pack(anchor="w", pady=10)
        actions = ttk.Frame(frame); actions.pack(fill="x", pady=(0,10))
        ttk.Button(actions, text="HIBP breach check", command=self.run_hibp).pack(side="left", padx=(0,8))
        ttk.Button(actions, text="Offline AI summary", command=self.show_offline).pack(side="left", padx=(0,8))
        ttk.Button(actions, text="Online AI summary (redacted data)", command=self.show_online).pack(side="left")
        exports = ttk.Frame(frame); exports.pack(fill="x", pady=(0,10))
        for fmt in ("html","json","csv"):
            ttk.Button(exports, text=f"Save {fmt.upper()}", command=lambda f=fmt:self.export(f)).pack(side="left", padx=(0,8))
        self.output = tk.Text(frame, bg="#17252f", fg="#e8f1f2", insertbackground="white", wrap="word", font=("Consolas",10), relief="flat")
        self.output.pack(fill="both", expand=True)
        self.output.insert("end", "Enter an email address and select Analyze.\nDNS/WHOIS lookups are passive. HIBP and online AI are optional.\n")
    def write(self, text):
        self.output.delete("1.0","end"); self.output.insert("end", text)
    def run_analysis(self):
        try:
            self.data = analyze(self.email.get())
            self.write("ANALYSIS COMPLETE\n\n" + __import__("json").dumps(self.data, indent=2, default=str))
        except Exception as exc: messagebox.showerror("Analysis error", str(exc))
    def run_hibp(self):
        if not self.authorized.get():
            messagebox.showwarning("Authorization required", "Confirm that you own or are authorized to assess this email.")
            return
        if not self.data: self.run_analysis()
        if self.data:
            self.data["hibp"] = check_breach(self.email.get().strip())
            self.write(__import__("json").dumps(self.data, indent=2, default=str))
    def show_offline(self):
        if not self.data: self.run_analysis()
        if self.data: self.write(offline_summary(self.data))
    def show_online(self):
        if not self.data: self.run_analysis()
        if not self.data: return
        if not messagebox.askyesno("External AI", "Send a minimized, redacted technical summary (not the full email address) to the configured AI provider?"):
            return
        result = online_summary(self.data)
        self.write(result.get("summary") or result.get("error","No response"))
    def export(self, fmt):
        if not self.data: self.run_analysis()
        if self.data:
            try: messagebox.showinfo("Report saved", save_report(self.data, fmt))
            except Exception as exc: messagebox.showerror("Export error", str(exc))

if __name__ == "__main__":
    load_dotenv()
    window = tk.Tk()
    KritiApp(window)
    window.mainloop()
