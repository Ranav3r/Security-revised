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
import signal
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
        self.geometry("860x640")
        self.minsize(820, 560)

        self.process = None
        self.log_queue: queue.Queue[str] = queue.Queue()
        self._pyaudio_available = self._check_pyaudio()

        self._setup_style()
        self._build_widgets()
        self.after(100, self._drain_log_queue)

        # Closing the window (the OS "X" button) is NOT the same as
        # clicking Stop: Tkinter's default close behaviour only destroys
        # the window, it does nothing to a subprocess.Popen child -- that
        # child is a separate OS process and keeps running invisibly,
        # with no window left to Stop it from. Without this handler, the
        # Sender/MITM/Receiver backend can keep running (and keep
        # sending/relaying/playing audio) after its GUI appears to be
        # closed.
        self.protocol("WM_DELETE_WINDOW", self._on_window_close)

    def _setup_style(self):
        """Cosmetic only -- no behaviour here. A cleaner ttk theme plus a
        bold label style used for the section headings below."""
        style = ttk.Style(self)
        for candidate in ("clam", "alt", "default"):
            if candidate in style.theme_names():
                style.theme_use(candidate)
                break
        style.configure("Section.TLabelframe.Label", font=("TkDefaultFont", 9, "bold"))
        style.configure("Status.TLabel", font=("TkDefaultFont", 9, "italic"))

    # ------------------------------------------------------------------
    def _build_widgets(self):
        outer = ttk.Frame(self, padding=(12, 10))
        outer.pack(fill="both", expand=True)

        # -- Role / Mode -------------------------------------------------
        role_frame = ttk.LabelFrame(outer, text="Role & Mode", padding=10, style="Section.TLabelframe")
        role_frame.pack(fill="x")

        ttk.Label(role_frame, text="Role:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.role_var = tk.StringVar(value="Sender")
        role_box = ttk.Combobox(role_frame, textvariable=self.role_var,
                                 values=["Sender", "MITM (attacker)", "Receiver"],
                                 state="readonly", width=20)
        role_box.grid(row=0, column=1, padx=(0, 20))
        role_box.bind("<<ComboboxSelected>>", lambda e: self._refresh_options())

        ttk.Label(role_frame, text="Mode / Attack:").grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.mode_var = tk.StringVar(value="weak")
        self.mode_box = ttk.Combobox(role_frame, textvariable=self.mode_var,
                                      values=["weak", "secure"], state="readonly", width=20)
        self.mode_box.grid(row=0, column=3)

        # -- Network: address, port, discovery ---------------------------
        net_frame = ttk.LabelFrame(outer, text="Network", padding=10, style="Section.TLabelframe")
        net_frame.pack(fill="x", pady=(10, 0))

        ttk.Label(net_frame, text="Target / Listen IP:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.ip_var = tk.StringVar(value=config.MITM_IP)
        self.ip_entry = ttk.Entry(net_frame, textvariable=self.ip_var, width=22)
        self.ip_entry.grid(row=0, column=1, padx=(0, 20))

        ttk.Label(net_frame, text="Port:").grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.port_var = tk.StringVar(value=str(config.PORT_SENDER_TO_MITM))
        ttk.Entry(net_frame, textvariable=self.port_var, width=12).grid(row=0, column=3, sticky="w")

        ttk.Separator(net_frame, orient="horizontal").grid(row=1, column=0, columnspan=4,
                                                            sticky="ew", pady=8)

        self.auto_discover_var = tk.BooleanVar(value=False)
        self.discover_chk = ttk.Checkbutton(net_frame, text="Auto-discover", variable=self.auto_discover_var,
                                             command=self._on_discover_toggle)
        self.discover_chk.grid(row=2, column=0, sticky="w", padx=(0, 20))
        ttk.Label(net_frame, text="Subnet (optional):").grid(row=2, column=1, sticky="e", padx=(0, 6))
        self.subnet_var = tk.StringVar(value="")
        ttk.Entry(net_frame, textvariable=self.subnet_var, width=22).grid(row=2, column=2, columnspan=2, sticky="w")

        # -- Security: fingerprint (secure-mode sender only) --------------
        security_frame = ttk.LabelFrame(outer, text="Security (secure mode)", padding=10,
                                         style="Section.TLabelframe")
        security_frame.pack(fill="x", pady=(10, 0))

        ttk.Label(security_frame, text="Receiver fingerprint:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.fingerprint_var = tk.StringVar(value="")
        ttk.Entry(security_frame, textvariable=self.fingerprint_var, width=58).grid(
            row=0, column=1, columnspan=3, sticky="we")
        security_frame.columnconfigure(1, weight=1)

        # -- Attack & voice-clone options (MITM role only) -----------------
        attack_frame = ttk.LabelFrame(outer, text="Attack / Voice-clone options", padding=10,
                                       style="Section.TLabelframe")
        attack_frame.pack(fill="x", pady=(10, 0))

        ttk.Label(attack_frame, text="Tamper mode (active):").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.tamper_mode_var = tk.StringVar(value="noise")
        self.tamper_mode_box = ttk.Combobox(attack_frame, textvariable=self.tamper_mode_var,
                                             values=["noise", "mute", "reverse"], state="readonly", width=18)
        self.tamper_mode_box.grid(row=0, column=1, padx=(0, 20))

        ttk.Label(attack_frame, text="Voice source (voice_clone):").grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.voice_source_var = tk.StringVar(value="live")
        self.voice_source_box = ttk.Combobox(attack_frame, textvariable=self.voice_source_var,
                                              values=["live", "file"], state="readonly", width=12)
        self.voice_source_box.grid(row=0, column=3, sticky="w")

        ttk.Label(attack_frame, text="Clip .wav (file mode):").grid(row=1, column=0, sticky="w",
                                                                     padx=(0, 6), pady=(8, 0))
        self.clip_path = tk.StringVar(value="logs/cloned.wav")
        ttk.Entry(attack_frame, textvariable=self.clip_path, width=30).grid(row=1, column=1, columnspan=3,
                                                                             sticky="we", pady=(8, 0))

        # -- Controls ------------------------------------------------------
        controls = ttk.Frame(outer, padding=(0, 12, 0, 6))
        controls.pack(fill="x")
        self.start_btn = ttk.Button(controls, text="▶ Start", command=self.start)
        self.start_btn.pack(side="left", padx=(0, 6))
        self.stop_btn = ttk.Button(controls, text="■ Stop (Ctrl+C)", command=self.stop, state="disabled")
        self.stop_btn.pack(side="left", padx=6)

        ttk.Separator(controls, orient="vertical").pack(side="left", fill="y", padx=10)
        ttk.Button(controls, text="? Guide", command=self.show_guide).pack(side="left", padx=6)

        ttk.Separator(controls, orient="vertical").pack(side="left", fill="y", padx=10)

        utils = ttk.Frame(outer)
        utils.pack(fill="x")
        for text, cmd in [
            ("Run Unit Tests", self.run_unit_tests),
            ("Run Integration Tests", self.run_integration_tests),
            ("Generate RSA Keys (receiver only)", self.generate_keys),
            ("List Audio Devices (MITM, live voice-clone)", self.list_audio_devices),
            ("Factor small RSA (demo)", self.factor_rsa),
            ("Discover Receiver IP", self.discover_ip),
        ]:
            ttk.Button(utils, text=text, command=cmd).pack(side="left", padx=(0, 6), pady=(0, 6))

        # -- Log -------------------------------------------------------------
        log_frame = ttk.LabelFrame(outer, text="Live Output", padding=8, style="Section.TLabelframe")
        log_frame.pack(fill="both", expand=True, pady=(10, 0))
        self.log_box = tk.Text(log_frame, wrap="word", state="disabled", bg="#111", fg="#0f0",
                                insertbackground="#0f0", font="TkFixedFont", relief="flat",
                                padx=8, pady=6)
        log_scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_box.yview)
        self.log_box.configure(yscrollcommand=log_scroll.set)
        self.log_box.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")

        self._refresh_options()

    def _refresh_options(self):
        role = self.role_var.get()
        # Reset discovery state on every role change so a checkbox ticked
        # for one role doesn't silently carry over to a role it doesn't
        # apply to.
        self.auto_discover_var.set(False)
        self.ip_entry.configure(state="normal")

        if role == "Sender":
            self.mode_box["values"] = ["weak", "secure"]
            self.mode_var.set("weak")
            self.ip_var.set(config.MITM_IP)
            self.port_var.set(str(config.PORT_SENDER_TO_MITM))
            self.discover_chk.configure(text="Auto-discover MITM", state="normal")
        elif role == "MITM (attacker)":
            self.mode_box["values"] = ["none", "passive", "active", "voice_clone"]
            self.mode_var.set("passive")
            self.ip_var.set(config.RECEIVER_IP)
            self.port_var.set(str(config.PORT_SENDER_TO_MITM))
            self.discover_chk.configure(text="Auto-discover Receiver", state="normal")
        else:  # Receiver
            self.mode_box["values"] = ["weak", "secure"]
            self.mode_var.set("weak")
            self.ip_var.set("0.0.0.0")
            self.port_var.set(str(config.PORT_MITM_TO_RECEIVER))
            # The receiver only listens; it has nothing to discover.
            self.discover_chk.configure(text="Auto-discover (not applicable)", state="disabled")
            self.ip_entry.configure(state="disabled")

    def _on_discover_toggle(self):
        self.ip_entry.configure(state="disabled" if self.auto_discover_var.get() else "normal")

    @staticmethod
    def _check_pyaudio() -> bool:
        """sender.py, mitm.py and receiver.py all import common/audio_io.py
        at module load, unconditionally, and audio_io.py requires PyAudio
        -- regardless of role or mode. _run_command() always launches
        those scripts with sys.executable (the SAME interpreter running
        this GUI), so checking the import here is an accurate stand-in
        for whether the subprocess will succeed, and lets us fail fast
        with a clear message instead of a confusing subprocess crash."""
        try:
            import pyaudio  # noqa: F401
            return True
        except ImportError:
            return False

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
        try:
            self.start_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
        except tk.TclError:
            # The window-close handler can synchronously stop this same
            # process and destroy() the window while this background
            # thread is still unwinding its readline loop; the widgets
            # are gone by then, which is fine since we're closing anyway.
            pass

    def _run_command(self, cmd: list[str]):
        # Insert "-u" right after the interpreter so the CHILD's stdout is
        # unbuffered. sender.py/mitm.py/receiver.py print() without
        # flush=True; that's fine when stdout is a real terminal (Python
        # line-buffers a tty), but here stdout is a pipe, so CPython
        # switches to full block buffering -- prints sit in a buffer
        # until it fills or the process exits, which is why the log box
        # can look dead even while the backend is working normally.
        # bufsize=1 below only affects how the GUI reads the pipe; it
        # can't force the child itself to flush sooner.
        if len(cmd) > 1 and cmd[1] != "-u":
            cmd = [cmd[0], "-u"] + cmd[1:]
        self._log("Running: " + " ".join(cmd) + "\n")
        popen_kwargs = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        self.process = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, **popen_kwargs,
        )
        threading.Thread(target=self._stream_process_output, args=(self.process,), daemon=True).start()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")

    # ------------------------------------------------------------------
    def start(self):
        if not self._pyaudio_available:
            messagebox.showerror(
                "PyAudio not found in this Python environment",
                "This GUI is currently running under:\n\n"
                f"  {sys.executable}\n\n"
                "That environment doesn't have PyAudio installed. Sender, "
                "MITM and Receiver all need it (they import it at startup "
                "no matter which role or mode you pick), so Start would "
                "launch and immediately crash.\n\n"
                "If that path looks like it's inside 'tts_env': that's the "
                "voice-clone/TTS environment (see requirements-tts.txt), "
                "meant only for voice_clone/synthesize.py's offline clip "
                "rendering. It is not the environment the GUI itself "
                "should run under.\n\n"
                "Close this GUI and relaunch it with the project's main "
                "environment instead (the one with requirements.txt "
                "installed), e.g.:\n"
                "  path\\to\\main\\venv\\Scripts\\python.exe gui.py")
            return

        role = self.role_var.get()
        mode = self.mode_var.get()
        ip = self.ip_var.get()
        port = self.port_var.get()
        py = sys.executable
        auto_discover = self.auto_discover_var.get()
        subnet = self.subnet_var.get().strip()

        if role == "Sender":
            cmd = [py, "sender/sender.py", "--mode", mode, "--target-port", port]
            if auto_discover:
                cmd += ["--auto-discover"]
                if subnet:
                    cmd += ["--subnet", subnet]
            else:
                cmd += ["--target-ip", ip]
            if mode == "secure":
                fingerprint = self.fingerprint_var.get().strip()
                if not fingerprint:
                    messagebox.showerror(
                        "Receiver fingerprint required",
                        "Secure mode requires the receiver's RSA public-key fingerprint "
                        "(shown on the receiver's console at startup). Enter it in the "
                        "'Receiver fingerprint (secure mode)' field before starting.")
                    return
                cmd += ["--receiver-fingerprint", fingerprint]
        elif role == "MITM (attacker)":
            cmd = [py, "mitm/mitm.py", "--attack", mode, "--listen-port", port]
            if auto_discover:
                cmd += ["--auto-discover-receiver"]
                if subnet:
                    cmd += ["--subnet", subnet]
            else:
                cmd += ["--receiver-ip", ip]
            if mode == "active":
                cmd += ["--tamper-mode", self.tamper_mode_var.get()]
            if mode == "voice_clone":
                voice_source = self.voice_source_var.get()
                cmd += ["--voice-source", voice_source]
                if voice_source == "file":
                    cmd += ["--clip", self.clip_path.get()]
                # No --mic-device-index control: that belongs to the live
                # voice-changer + virtual-cable path (see README-tts.md),
                # which isn't set up. If --voice-source live is picked
                # anyway, mitm.py falls back to its own default (the
                # system default input device).
        else:
            cmd = [py, "receiver/receiver.py", "--mode", mode, "--listen-port", port]

        self._run_command(cmd)

    def stop(self):
        proc = self.process
        if not proc or proc.poll() is not None:
            self.stop_btn.configure(state="disabled")
            return
        self._log("\n[GUI] Stopping: sending a graceful interrupt (like Ctrl+C) ...\n")
        self.stop_btn.configure(state="disabled")
        threading.Thread(target=self._graceful_stop, args=(proc,), daemon=True).start()

    def _graceful_stop(self, proc):
        """Send the backend process the same kind of signal a real Ctrl+C
        would, so its own KeyboardInterrupt/finally cleanup (closing
        sockets, speaker/mic streams -- confirmed present in sender.py,
        mitm.py and receiver.py) gets a chance to run, instead of jumping
        straight to terminate(). Falls back to terminate()/kill() if the
        process doesn't exit on its own within a few seconds."""
        try:
            if os.name == "nt":
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                proc.send_signal(signal.SIGINT)
            proc.wait(timeout=5)
            self._log("[GUI] Process stopped cleanly.\n")
            return
        except subprocess.TimeoutExpired:
            self._log("[GUI] Graceful stop timed out; forcing termination.\n")
        except Exception as e:
            self._log(f"[GUI] Could not send graceful stop signal ({e}); forcing termination.\n")
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        except Exception as e:
            self._log(f"[GUI] Error during forced termination: {e}\n")

    def _on_window_close(self):
        proc = self.process
        if not proc or proc.poll() is not None:
            # Nothing running -- close exactly like before, no prompt.
            self.destroy()
            return

        if not messagebox.askyesno(
            "Stop the running process before closing?",
            f"A backend process is still running (PID {proc.pid}).\n\n"
            "Closing this window does NOT stop it by itself -- it is a "
            "separate process and would keep running in the background "
            "(still sending / relaying / playing audio) with no window "
            "left to Stop it from.\n\n"
            "Stop it now and close the window?"):
            return  # Cancelled: leave the window open, process untouched.

        self._log("\n[GUI] Window closing: stopping the running process first ...\n")
        self._graceful_stop(proc)  # Synchronous here (we're closing anyway).
        self.destroy()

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
        if not self._pyaudio_available:
            messagebox.showerror(
                "PyAudio not found in this Python environment",
                "voice_clone/devices.py needs PyAudio, which isn't installed "
                f"under this interpreter:\n\n  {sys.executable}\n\n"
                "Relaunch the GUI with the project's main environment "
                "(the one with requirements.txt installed), not tts_env.")
            return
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

    # ------------------------------------------------------------------
    # In-app guide, adapted from README.md so the run order and the
    # secure-mode fingerprint steps are visible without leaving the GUI
    # mid-demo.
    def show_guide(self):
        if getattr(self, "_guide_win", None) is not None and self._guide_win.winfo_exists():
            self._guide_win.lift()
            self._guide_win.focus_set()
            return

        win = tk.Toplevel(self)
        self._guide_win = win
        win.title("Guide")
        win.geometry("620x520")
        win.transient(self)

        notebook = ttk.Notebook(win)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        for title, body in (
            ("Quick Start", self._GUIDE_QUICK_START),
            ("Secure Mode", self._GUIDE_SECURE_MODE),
            ("Troubleshooting", self._GUIDE_TROUBLESHOOTING),
        ):
            tab = ttk.Frame(notebook)
            notebook.add(tab, text=title)
            text = tk.Text(tab, wrap="word", state="normal", relief="flat",
                            padx=10, pady=10, font="TkDefaultFont")
            text.insert("1.0", body)
            text.configure(state="disabled")
            scroll = ttk.Scrollbar(tab, orient="vertical", command=text.yview)
            text.configure(yscrollcommand=scroll.set)
            text.pack(side="left", fill="both", expand=True)
            scroll.pack(side="right", fill="y")

        ttk.Button(win, text="Close", command=win.destroy).pack(pady=(0, 10))

    _GUIDE_QUICK_START = (
        "RUN ORDER\n"
        "Always start in this order, from the project root on each laptop:\n"
        "  1. Receiver\n"
        "  2. MITM\n"
        "  3. Sender\n\n"
        "ROLES\n"
        "  Sender    captures the mic, encrypts each chunk, sends it on.\n"
        "  MITM      relays traffic between sender and receiver; can listen\n"
        "            in (passive), alter it (active), or inject a cloned\n"
        "            voice (voice_clone).\n"
        "  Receiver  verifies, decrypts, and plays the incoming audio.\n\n"
        "WEAK vs SECURE\n"
        "  weak    everyone shares one static key from common/config.py.\n"
        "          Models a leaked/badly-managed key. The MITM can decrypt\n"
        "          and forge audio.\n"
        "  secure  the sender generates a fresh AES session key and wraps\n"
        "          it with the receiver's RSA public key. The MITM cannot\n"
        "          decrypt, and tampering is rejected by HMAC.\n"
        "  Sender and receiver must use the SAME mode, or the receiver\n"
        "  rejects the connection.\n\n"
        "DISCOVERY\n"
        "  Manual IP entry is the default. Tick \"Auto-discover\" on the\n"
        "  Sender or MITM to scan the subnet instead of typing an IP -- it\n"
        "  errors out cleanly if zero or multiple hosts answer on the\n"
        "  port, so you can re-check instead of guessing.\n\n"
        "STOPPING\n"
        "  Stop sends a graceful interrupt (like Ctrl+C) so the backend's\n"
        "  own cleanup (closing sockets/audio streams) gets a chance to\n"
        "  run, then falls back to a forced termination if it doesn't\n"
        "  exit in a few seconds. Stop the sender first, then the MITM,\n"
        "  then the receiver -- the receiver exits after one session, so\n"
        "  restart it before each new run."
    )

    _GUIDE_SECURE_MODE = (
        "Secure mode needs the receiver's public-key fingerprint, so the\n"
        "sender can confirm it is encrypting to the real receiver and not\n"
        "to a key an attacker swapped in.\n\n"
        "1. Start the receiver with Mode = secure.\n"
        "   It prints a line of 64 hex characters on its console:\n\n"
        "       [RECEIVER] My RSA public key fingerprint (SHA-256):\n"
        "       [RECEIVER]   <64 hex characters>\n\n"
        "2. Start the MITM as usual.\n\n"
        "3. On the Sender, set Mode = secure and paste that fingerprint\n"
        "   into the \"Receiver fingerprint\" field before clicking Start.\n"
        "   The GUI blocks Start with an error dialog if it's left blank.\n\n"
        "NOTES\n"
        "  - Upper/lower case and colons between byte pairs are both fine.\n"
        "  - The sender checks the fingerprint against\n"
        "    keys/receiver_public.pem before connecting. If it's missing,\n"
        "    malformed, or doesn't match, the sender exits WITHOUT\n"
        "    connecting.\n"
        "  - The fingerprint stays the same until the RSA keys are\n"
        "    regenerated.\n"
        "  - Pass the fingerprint to the sender over a channel the MITM\n"
        "    cannot alter (read it aloud, type it from the receiver's\n"
        "    screen, etc.). If it travels over the connection the\n"
        "    attacker controls, the check protects nothing.\n\n"
        "ONE-TIME RSA KEY SETUP\n"
        "  On the receiver's laptop only, click \"Generate RSA Keys\".\n"
        "  This creates keys/receiver_private.pem (keep on the receiver\n"
        "  only) and keys/receiver_public.pem (copy into the sender's\n"
        "  keys/ folder -- it's public, any transfer method is fine).\n"
        "  Do not regenerate after copying, or sender/receiver will hold\n"
        "  mismatched keys."
    )

    _GUIDE_TROUBLESHOOTING = (
        "PROBLEM -> LIKELY CAUSE\n\n"
        "\"PyAudio is not installed on this machine\" right after Start\n"
        "  -> The GUI itself was launched using the voice-clone/TTS\n"
        "     environment's python (tts_env), which only has the\n"
        "     Torch/Coqui-TTS packages, not PyAudio. Every role needs\n"
        "     PyAudio. Close the GUI and relaunch it with the project's\n"
        "     main environment instead -- the one requirements.txt was\n"
        "     installed into. tts_env is only for running\n"
        "     voice_clone/synthesize.py by hand to pre-render a clip.\n\n"
        "FileNotFoundError for receiver_public.pem on the sender\n"
        "  -> The public key was not copied into the sender's keys/ folder.\n\n"
        "Sender: \"receiver fingerprint MISMATCH\"\n"
        "  -> The fingerprint doesn't belong to the sender's copy of\n"
        "     receiver_public.pem. Re-copy the key file and re-copy the\n"
        "     fingerprint printed by the receiver.\n\n"
        "Sender: \"a receiver fingerprint is required\"\n"
        "  -> Fill in the \"Receiver fingerprint\" field (secure mode only).\n\n"
        "Receiver: \"mode mismatch\"\n"
        "  -> Sender and receiver have different Mode selections.\n\n"
        "Receiver: \"RSA unwrap failed\"\n"
        "  -> The sender used a different public key than the receiver's\n"
        "     private key.\n\n"
        "Sender cannot connect\n"
        "  -> Check the IP/port fields (or try Auto-discover), and make\n"
        "     sure the receiver and MITM were started first.\n\n"
        "Auto-discover finds zero or multiple hosts\n"
        "  -> Zero: the target isn't listening yet, or is on a different\n"
        "     subnet -- start it first, or set Subnet explicitly.\n"
        "     Multiple: more than one host answered on that port -- use\n"
        "     manual IP entry instead.\n\n"
        "Stop doesn't fully clean up on Windows\n"
        "  -> Known limitation: graceful stop relies on signal handling\n"
        "     the backend scripts don't implement on Windows, so it may\n"
        "     fall back to a forced termination. A second Start right\n"
        "     after should still work; if an audio device/port stays\n"
        "     busy, close and relaunch the GUI."
    )


if __name__ == "__main__":
    app = ProjectGUI()
    app.mainloop()