"""
gui.py
======
A minimal GUI front-end for the project (rubric: "GUI [2 Marks]").

Run this instead of the command line on any of the three laptops. It
lets you pick the role (Sender / MITM / Receiver), the mode/attack, and
shows a live log window, instead of typing the python command by hand
every time.

Requires Tk (included with the standard python.org installer on
Windows/Mac). On Ubuntu/Debian Linux you may need:
    sudo apt-get install python3-tk

Usage:
    python gui.py
"""
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import ttk, messagebox

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "common"))
import config  # noqa: E402


class ProjectGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("CS 401 Project - Secure Real-Time Audio Chat (AES + RSA + HMAC)")
        self.geometry("760x520")

        self.process = None
        self.log_queue: queue.Queue[str] = queue.Queue()

        self._build_widgets()
        self.after(100, self._drain_log_queue)

    # ------------------------------------------------------------------
    def _build_widgets(self):
        top = ttk.Frame(self, padding=10)
        top.pack(fill="x")

        ttk.Label(top, text="Role:").grid(row=0, column=0, sticky="w")
        self.role_var = tk.StringVar(value="Sender")
        role_box = ttk.Combobox(top, textvariable=self.role_var,
                                 values=["Sender", "MITM (attacker)", "Receiver"],
                                 state="readonly", width=20)
        role_box.grid(row=0, column=1, padx=5)
        role_box.bind("<<ComboboxSelected>>", lambda e: self._refresh_options())

        ttk.Label(top, text="Mode / Attack:").grid(row=0, column=2, sticky="w")
        self.mode_var = tk.StringVar(value="weak")
        self.mode_box = ttk.Combobox(top, textvariable=self.mode_var,
                                      values=["weak", "secure"], state="readonly", width=20)
        self.mode_box.grid(row=0, column=3, padx=5)

        ttk.Label(top, text="Target / Listen IP:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        self.ip_var = tk.StringVar(value=config.MITM_IP)
        ttk.Entry(top, textvariable=self.ip_var, width=22).grid(row=1, column=1, pady=(8, 0))

        ttk.Label(top, text="Port:").grid(row=1, column=2, sticky="w", pady=(8, 0))
        self.port_var = tk.StringVar(value=str(config.PORT_SENDER_TO_MITM))
        ttk.Entry(top, textvariable=self.port_var, width=22).grid(row=1, column=3, pady=(8, 0))

        # -- Extra options, only meaningful for MITM role + voice_clone mode --
        ttk.Label(top, text="Voice source:").grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.voice_source_var = tk.StringVar(value="live")
        self.voice_source_box = ttk.Combobox(top, textvariable=self.voice_source_var,
                                              values=["live", "file"], state="readonly", width=20)
        self.voice_source_box.grid(row=2, column=1, pady=(8, 0))

        ttk.Label(top, text="Mic device index (live):").grid(row=2, column=2, sticky="w", pady=(8, 0))
        self.mic_index_var = tk.StringVar(value="")
        ttk.Entry(top, textvariable=self.mic_index_var, width=22).grid(row=2, column=3, pady=(8, 0))

        ttk.Label(top, text="Clip .wav (file mode):").grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.clip_path = tk.StringVar(value="logs/cloned.wav")
        ttk.Entry(top, textvariable=self.clip_path, width=40).grid(row=3, column=1, columnspan=3,
                                                                           sticky="w", pady=(8, 0))

        btns = ttk.Frame(self, padding=10)
        btns.pack(fill="x")
        self.start_btn = ttk.Button(btns, text="Start", command=self.start)
        self.start_btn.pack(side="left", padx=5)
        self.stop_btn = ttk.Button(btns, text="Stop (Ctrl+C)", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=5)
        ttk.Button(btns, text="Run Unit Tests", command=self.run_unit_tests).pack(side="left", padx=5)
        ttk.Button(btns, text="Run Integration Tests", command=self.run_integration_tests).pack(side="left", padx=5)
        ttk.Button(btns, text="Generate RSA Keys (receiver only)", command=self.generate_keys).pack(side="left", padx=5)
        ttk.Button(btns, text="List Audio Devices (MITM, live voice-clone)",
                   command=self.list_audio_devices).pack(side="left", padx=5)
        ttk.Button(btns, text="Factor small RSA (demo)", command=self.factor_rsa).pack(side="left", padx=5)
        ttk.Button(btns, text="Discover Receiver IP", command=self.discover_ip).pack(side="left", padx=5)

        log_frame = ttk.Frame(self, padding=10)
        log_frame.pack(fill="both", expand=True)
        self.log_box = tk.Text(log_frame, wrap="word", state="disabled", bg="#111", fg="#0f0")
        self.log_box.pack(fill="both", expand=True)

        self._refresh_options()

    def _refresh_options(self):
        role = self.role_var.get()
        if role == "Sender":
            self.mode_box["values"] = ["weak", "secure"]
            self.mode_var.set("weak")
            self.ip_var.set(config.MITM_IP)
            self.port_var.set(str(config.PORT_SENDER_TO_MITM))
        elif role == "MITM (attacker)":
            self.mode_box["values"] = ["none", "passive", "active", "voice_clone"]
            self.mode_var.set("passive")
            self.ip_var.set(config.RECEIVER_IP)
            self.port_var.set(str(config.PORT_SENDER_TO_MITM))
        else:  # Receiver
            self.mode_box["values"] = ["weak", "secure"]
            self.mode_var.set("weak")
            self.ip_var.set("0.0.0.0")
            self.port_var.set(str(config.PORT_MITM_TO_RECEIVER))

    # ------------------------------------------------------------------
    def _log(self, text: str):
        self.log_queue.put(text)

    def _drain_log_queue(self):
        while not self.log_queue.empty():
            line = self.log_queue.get_nowait()
            self.log_box.configure(state="normal")
            self.log_box.insert("end", line)
            self.log_box.see("end")
            self.log_box.configure(state="disabled")
        self.after(100, self._drain_log_queue)

    def _stream_process_output(self, proc):
        for line in iter(proc.stdout.readline, ""):
            self._log(line)
        proc.wait()
        self._log(f"\n[process exited with code {proc.returncode}]\n")
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def _run_command(self, cmd: list[str]):
        self._log("Running: " + " ".join(cmd) + "\n")
        self.process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1,
        )
        threading.Thread(target=self._stream_process_output, args=(self.process,), daemon=True).start()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")

    # ------------------------------------------------------------------
    def start(self):
        role = self.role_var.get()
        mode = self.mode_var.get()
        ip = self.ip_var.get()
        port = self.port_var.get()
        py = sys.executable

        if role == "Sender":
            cmd = [py, "sender/sender.py", "--mode", mode, "--target-ip", ip, "--target-port", port]
        elif role == "MITM (attacker)":
            cmd = [py, "mitm/mitm.py", "--attack", mode, "--listen-port", port, "--receiver-ip", ip]
            if mode == "voice_clone":
                voice_source = self.voice_source_var.get()
                cmd += ["--voice-source", voice_source]
                if voice_source == "file":
                    cmd += ["--clip", self.clip_path.get()]
                elif self.mic_index_var.get().strip():
                    cmd += ["--mic-device-index", self.mic_index_var.get().strip()]
        else:
            cmd = [py, "receiver/receiver.py", "--mode", mode, "--listen-port", port]

        self._run_command(cmd)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
        self.stop_btn.configure(state="disabled")

    def run_unit_tests(self):
        self._run_command([sys.executable, "-m", "unittest", "tests/test_crypto.py", "-v"])

    def run_integration_tests(self):
        self._run_command([sys.executable, "-m", "unittest", "tests/test_integration.py", "-v"])

    def generate_keys(self):
        if messagebox.askyesno("Generate RSA keys",
                                "This should be run ONCE on the RECEIVER's laptop only. Continue?"):
            self._run_command([sys.executable, "keys/generate_rsa_keys.py"])

    def list_audio_devices(self):
        """Run on the MITM laptop to find the virtual-cable device index for
        live voice-clone mode (voice_clone/devices.py)."""
        self._run_command([sys.executable, "voice_clone/devices.py"])

    def factor_rsa(self):
        """Educational RSA-factorization demo. Always runs against a small,
        toy key -- never the real 2048-bit project keys."""
        self._run_command([sys.executable, "cryptanalysis/factor_rsa.py", "--bits", "40"])

    def discover_ip(self):
        """Find whichever host on the local subnet is listening on the given
        port, instead of hard-coding an IP in common/config.py."""
        port = self.port_var.get() or str(config.PORT_MITM_TO_RECEIVER)
        self._run_command([sys.executable, "network_discovery.py", "--port", port])


if __name__ == "__main__":
    app = ProjectGUI()
    app.mainloop()
