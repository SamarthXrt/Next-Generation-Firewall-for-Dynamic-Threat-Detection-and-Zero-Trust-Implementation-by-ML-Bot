"""
Bot Launcher Window for Firewall ML IDS
"""

import tkinter as tk
import threading
import time


class BotLauncher:
    """Bot Launcher Window"""

    def __init__(self, on_activate_callback=None):
        self.on_activate = on_activate_callback
        self.root = tk.Tk()
        self.root.title("NG-FIREWALL Bot")
        self.root.geometry("400x650")
        self.root.resizable(False, False)
        
        # Theme colors
        self.bg = '#0a0e1a'
        self.accent = '#00ff88'
        self.gray = '#9ca3af'
        self.warning = '#ffaa00'
        
        self.root.config(bg=self.bg)
        
        self.build_ui()
        
        # Start 3 second configuration timer
        self.countdown = 3
        self.root.after(100, self.update_countdown)

    def build_ui(self):
        """Build UI"""
        
        # Logo
        tk.Label(
            self.root,
            text="🛡️",
            font=("Segoe UI Emoji", 70),
            bg=self.bg,
            fg=self.accent
        ).pack(pady=(30, 10))
        
        # Title
        tk.Label(
            self.root,
            text="NG-FIREWALL",
            font=("Arial", 26, "bold"),
            fg=self.accent,
            bg=self.bg
        ).pack()
        
        tk.Label(
            self.root,
            text="Machine Learning IDS",
            font=("Arial", 11),
            fg=self.gray,
            bg=self.bg
        ).pack(pady=(0, 20))
        
        # Status message
        self.status_label = tk.Label(
            self.root,
            text="⏳ Bot is getting configured...",
            font=("Arial", 13, "bold"),
            fg=self.warning,
            bg=self.bg
        )
        self.status_label.pack(pady=10)
        
        # Timer countdown label
        self.timer_label = tk.Label(
            self.root,
            text="Please wait: 3",
            font=("Arial", 11),
            fg=self.gray,
            bg=self.bg
        )
        self.timer_label.pack(pady=5)
        
        # Placeholder for button (will be replaced)
        self.btn_placeholder = tk.Label(
            self.root,
            text="",
            bg=self.bg,
            height=4
        )
        self.btn_placeholder.pack(pady=20)
        
        # Footer
        tk.Label(
            self.root,
            text="Intelligent Threat Detection System",
            font=("Arial", 9),
            fg=self.gray,
            bg=self.bg
        ).pack(side=tk.BOTTOM, pady=20)

    def update_countdown(self):
        """Update countdown timer"""
        if self.countdown > 0:
            self.timer_label.config(text=f"Please wait: {self.countdown}")
            self.countdown -= 1
            self.root.after(1000, self.update_countdown)
        else:
            # Timer finished - show START button
            self.status_label.config(text="✅ Bot configured!", fg=self.accent)
            self.timer_label.config(text="Click START to begin")
            
            # Remove placeholder and add button
            self.btn_placeholder.destroy()
            
            self.btn = tk.Button(
                self.root,
                text="  ▶  START  ",
                font=("Arial", 20, "bold"),
                bg=self.accent,
                fg="black",
                activebackground="#00dd77",
                activeforeground="black",
                relief="raised",
                bd=4,
                padx=30,
                pady=10,
                command=self.on_start_click
            )
            self.btn.pack(pady=20)
            print("START button created!")

    def on_start_click(self):
        """Button clicked"""
        print("START button clicked!")
        
        self.btn.config(text="LOADING...", bg=self.warning, state="disabled")
        self.status_label.config(text="● LAUNCHING...", fg=self.warning)
        self.timer_label.config(text="Opening main interface...")
        
        def launch():
            time.sleep(1)
            print("Launching main GUI...")
            self.root.after(0, self.go_to_main)
        
        threading.Thread(target=launch, daemon=True).start()

    def go_to_main(self):
        """Close and launch main"""
        print("Closing launcher, opening main GUI...")
        self.root.destroy()
        # Give the window a moment to close before launching main
        import time
        time.sleep(0.5)
        if self.on_activate:
            self.on_activate()

    def run(self):
        self.root.mainloop()


def show_launcher(on_activate_callback=None):
    launcher = BotLauncher(on_activate_callback)
    launcher.run()


if __name__ == "__main__":
    show_launcher(lambda: print("Main GUI would open here!"))
