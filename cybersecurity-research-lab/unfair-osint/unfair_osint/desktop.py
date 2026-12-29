"""Small Tkinter desktop shell for the shared tool engine."""
import json, tkinter as tk
from tkinter import ttk, messagebox
from .registry import TOOLS, run_tool

def launch():
    root=tk.Tk()
    root.title("Unfair OSINT")
    root.geometry("1000x700")
    root.configure(bg="#0b1020")
    style=ttk.Style()
    try: style.theme_use("clam")
    except tk.TclError: pass
    style.configure("TFrame",background="#0b1020")
    style.configure("TLabel",background="#0b1020",foreground="#e8f2ff")
    style.configure("TButton",padding=8)
    style.configure("TCombobox",fieldbackground="#142036",background="#142036",foreground="#e8f2ff")
    header=ttk.Frame(root,padding=16); header.pack(fill="x")
    ttk.Label(header,text="◈  UNFAIR OSINT",font=("Segoe UI",20,"bold"),foreground="#69d7f5").pack(anchor="w")
    ttk.Label(header,text="Open-source intelligence · local-first research workbench").pack(anchor="w")
    body=ttk.Frame(root,padding=16); body.pack(fill="both",expand=True)
    left=ttk.Frame(body); left.pack(side="left",fill="y",padx=(0,14))
    right=ttk.Frame(body); right.pack(side="left",fill="both",expand=True)
    ttk.Label(left,text="TOOL DIRECTORY").pack(anchor="w")
    search=tk.StringVar()
    ent=ttk.Entry(left,textvariable=search,width=34); ent.pack(fill="x",pady=6)
    listing=tk.Listbox(left,width=38,height=28,bg="#121b2d",fg="#e8f2ff",selectbackground="#24506b",borderwidth=0)
    listing.pack(fill="y",expand=True)
    ttk.Label(right,text="INPUT").pack(anchor="w")
    input_box=tk.Text(right,height=8,bg="#121b2d",fg="#e8f2ff",insertbackground="white",wrap="word",borderwidth=0)
    input_box.pack(fill="x",pady=6)
    ttk.Label(right,text="RESULT").pack(anchor="w",pady=(12,0))
    output=tk.Text(right,bg="#080e19",fg="#cde8f4",insertbackground="white",wrap="word",borderwidth=0)
    output.pack(fill="both",expand=True,pady=6)
    current=[None]; visible=[]
    def refresh(*_):
        nonlocal visible
        q=search.get().lower()
        visible=[t for t in TOOLS if q in (t.name+" "+t.category+" "+t.mode).lower()]
        listing.delete(0,"end")
        for t in visible: listing.insert("end",f"{t.name}  ·  {t.category}")
    def run():
        if not current[0]:
            messagebox.showinfo("Unfair OSINT","Select a tool first."); return
        value=input_box.get("1.0","end").strip()
        try: result=run_tool(current[0].id,value)
        except Exception as exc: result={"error":str(exc)}
        output.delete("1.0","end"); output.insert("1.0",json.dumps(result,indent=2,default=str))
    def choose(_):
        sel=listing.curselection()
        if sel:
            current[0]=visible[sel[0]]
            output.delete("1.0","end")
            output.insert("1.0",current[0].description+"\n\nOnly research public data or systems you are authorized to examine.")
    listing.bind("<<ListboxSelect>>",choose)
    search.trace_add("write",refresh)
    ttk.Button(right,text="RUN SELECTED TOOL",command=run).pack(anchor="w",pady=6)
    refresh()
    root.mainloop()
