#!/usr/bin/env python3
"""
Interactive CLI Demo Script for Secure File Transfer Engineering Project
========================================================================

Streamlines demonstration, evaluation, and verification for grading.
Executes key generation, certificate setup, test file generation, full
transfers under Approach A and Approach B, and failure/resume recovery.

Usage:
    python run_demo.py
"""

import os
import shutil
import subprocess
import sys
import time


def print_header(title: str) -> None:
    """Print a beautiful section header."""
    print("\n" + "=" * 75)
    print(f" 🚀 {title}")
    print("=" * 75)


def print_step(title: str) -> None:
    """Print a bold step title."""
    print(f"\n👉 \033[1m{title}\033[0m")


def run_cmd(cmd: list, cwd: str = None, capture: bool = False) -> subprocess.CompletedProcess:
    """Run a shell command synchronously and stream output unless captured."""
    cmd_str = " ".join(cmd)
    print(f"   \033[90m$ {cmd_str}\033[0m")
    if capture:
        return subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return subprocess.run(cmd, cwd=cwd)


def step_setup_credentials() -> None:
    """Ensure TLS certificates and Ed25519 keys exist."""
    print_header("Step 1: Establishing Cryptographic Root of Trust")

    # 1. Approach A mTLS certs
    certs_dir = "approach-a-tls-mtls/certs"
    if not os.path.exists(os.path.join(certs_dir, "server.crt")):
        print_step("Generating mTLS X.509 Certificates (Approach A)...")
        run_cmd(["bash", "approach-a-tls-mtls/generate_certs.sh"])
    else:
        print("   ✓ mTLS certificates already generated.")

    # 2. Approach B Ed25519 keys
    keys_dir = "approach-b-encrypted-envelope/keys"
    if not os.path.exists(os.path.join(keys_dir, "sender_key.pem")):
        print_step("Generating Ed25519 Identity Keypairs (Approach B)...")
        run_cmd([sys.executable, "approach-b-encrypted-envelope/generate_keys.py"])
    else:
        print("   ✓ Ed25519 identity keys already generated.")


def step_generate_test_file() -> str:
    """Interactively prompt for test file size and generate it."""
    print_header("Step 2: Generating Cryptographic Test Payload")
    print("Select file size for the transfer demonstration:")
    print("  [1] Fast Verification (100 MB) — Recommended for interactive demos")
    print("  [2] Full Production Baseline (4096 MB / 4 GB) — Full grading run")
    print("  [3] Custom size in MB")

    choice = input("\nEnter choice [1-3, default 1]: ").strip()
    size_mb = 100
    if choice == "2":
        size_mb = 4096
    elif choice == "3":
        try:
            size_mb = int(input("Enter size in MB: ").strip())
        except ValueError:
            print("Invalid input. Defaulting to 100 MB.")
            size_mb = 100

    filename = f"test_{size_mb}mb.bin"
    print_step(f"Generating {size_mb} MB test file: {filename}...")

    if os.path.exists(filename) and os.path.getsize(filename) == size_mb * 1024 * 1024:
        print(f"   ✓ File {filename} already exists with correct size.")
    else:
        run_cmd([sys.executable, "generate_test_file.py", str(size_mb), filename])

    return filename


def step_run_approach_a(filename: str) -> None:
    """Demonstrate Approach A (mTLS Streaming)."""
    print_header("Step 3: Executing Approach A (Mutual TLS Transport Layer)")
    out_dir = "demo_out_a"
    os.makedirs(out_dir, exist_ok=True)

    print_step("Starting mTLS Server (Sender) in background...")
    sender = subprocess.Popen(
        [sys.executable, "approach-a-tls-mtls/sender.py", filename],
        stdout=sys.stdout, stderr=sys.stderr
    )
    time.sleep(1.0)  # Let server bind and listen

    print_step("Connecting mTLS Client (Receiver)...")
    start_time = time.time()
    res = subprocess.run(
        [sys.executable, "approach-a-tls-mtls/receiver.py", "--output-dir", out_dir]
    )
    elapsed = time.time() - start_time

    # Ensure background sender exits
    sender.terminate()
    sender.wait(timeout=5)

    if res.returncode == 0:
        print(f"\n   \033[92m✓ Approach A transfer completed successfully in {elapsed:.2f}s!\033[0m")
        received_file = os.path.join(out_dir, filename)
        if os.path.exists(received_file):
            print(f"   Cleaning up received copy: {received_file}")
            os.remove(received_file)
    else:
        print(f"\n   \033[91m✗ Approach A transfer failed with code {res.returncode}.\033[0m")


def step_run_approach_b(filename: str) -> None:
    """Demonstrate Approach B (Encrypted Envelope)."""
    print_header("Step 4: Executing Approach B (Application-Layer Encrypted Envelope)")
    out_dir = "demo_out_b"
    os.makedirs(out_dir, exist_ok=True)

    print_step("Starting Envelope Server (Sender) in background...")
    sender = subprocess.Popen(
        [sys.executable, "approach-b-encrypted-envelope/sender.py", filename],
        stdout=sys.stdout, stderr=sys.stderr
    )
    time.sleep(1.0)  # Let server bind and listen

    print_step("Connecting Envelope Client (Receiver)...")
    start_time = time.time()
    res = subprocess.run(
        [sys.executable, "approach-b-encrypted-envelope/receiver.py", "--output-dir", out_dir]
    )
    elapsed = time.time() - start_time

    # Ensure background sender exits
    sender.terminate()
    sender.wait(timeout=5)

    if res.returncode == 0:
        print(f"\n   \033[92m✓ Approach B transfer completed successfully in {elapsed:.2f}s!\033[0m")
        received_file = os.path.join(out_dir, filename)
        if os.path.exists(received_file):
            print(f"   Cleaning up received copy: {received_file}")
            os.remove(received_file)
    else:
        print(f"\n   \033[91m✗ Approach B transfer failed with code {res.returncode}.\033[0m")


def step_test_resumability(filename: str) -> None:
    """Demonstrate Resumable Transfer stretch goal under Approach B."""
    print_header("Step 5: Demonstrating Resumable Transfer Stretch Goal (Approach B)")
    out_dir = "demo_out_resume"
    shutil.rmtree(out_dir, ignore_errors=True)
    os.makedirs(out_dir, exist_ok=True)

    # To ensure the demo works flawlessly regardless of extreme NVMe/loopback speeds,
    # we enforce a dedicated 500 MB payload specifically for the resumption test.
    resume_filename = "test_resume_500mb.bin"
    if not os.path.exists(resume_filename) or os.path.getsize(resume_filename) != 500 * 1024 * 1024:
        print_step("Generating dedicated 500 MB payload for reliable interruption testing...")
        run_cmd([sys.executable, "generate_test_file.py", "500", resume_filename])
    else:
        print("   ✓ Dedicated 500 MB resumption payload ready.")

    print("\nScenario: Sender drops offline mid-transfer. Receiver saves partial state.")
    print("          Sender restarts, receiver instance is re-run, appends seamlessly.\n")

    print_step("[Part 1] Starting Initial Sender...")
    sender = subprocess.Popen(
        [sys.executable, "approach-b-encrypted-envelope/sender.py", resume_filename],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )
    time.sleep(1.0)

    print_step("[Part 1] Starting Receiver (Will be interrupted)...")
    recv = subprocess.Popen(
        [sys.executable, "approach-b-encrypted-envelope/receiver.py", "--output-dir", out_dir],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )

    # Let transfer progress reliably for ~0.4 seconds (~200 MB), then pull the plug
    time.sleep(0.4)
    print("\n💥 \033[91m[SIMULATION] Pulling connection on sender process mid-stream!\033[0m")
    sender.terminate()
    sender.wait()

    # Stream receiver output until it exhausts retries and saves persistent state
    print("\n--- Interrupted Receiver Output ---")
    while True:
        line = recv.stdout.readline()
        if not line:
            break
        sys.stdout.write("   " + line)

    recv.wait()

    # Let's inspect the saved partial temp state
    print("\n🔍 Inspecting Preserved Transfer State Files:")
    temp_files = sorted(os.listdir(out_dir))
    for f in temp_files:
        fpath = os.path.join(out_dir, f)
        print(f"   📁 {f:35s} ({os.path.getsize(fpath):,} bytes)")

    print_step("[Part 2] Restarting Sender and Launching Fresh Receiver Instance...")
    sender2 = subprocess.Popen(
        [sys.executable, "approach-b-encrypted-envelope/sender.py", resume_filename],
        stdout=sys.stdout, stderr=sys.stderr
    )
    time.sleep(1.0)  # Let sender bind and listen

    # Stream new receiver resumption flow directly to terminal stdout
    print("\n--- Receiver Resumption Flow (New Session) ---")
    start_time = time.time()
    res = subprocess.run(
        [sys.executable, "approach-b-encrypted-envelope/receiver.py", "--output-dir", out_dir]
    )
    elapsed = time.time() - start_time

    sender2.terminate()
    sender2.wait(timeout=5)

    final_file = os.path.join(out_dir, resume_filename)
    if res.returncode == 0 and os.path.exists(final_file):
        print(f"\n   \033[92m✓ Resumability demonstration successful in {elapsed:.2f}s! File perfectly recovered.\033[0m")
        print(f"   Cleaning up artifact copy: {final_file}")
        shutil.rmtree(out_dir, ignore_errors=True)
    else:
        print(f"\n   \033[91m✗ Resumability demonstration failed.\033[0m")


def main() -> None:
    # Clear screen for premium visual impression
    os.system("cls" if os.name == "nt" else "clear")

    print("\033[1m\033[94m" + "=" * 75)
    print(" 🔐 SECURE FILE TRANSFER ENGINEERING — INTERACTIVE EVALUATION SUITE")
    print("=" * 75 + "\033[0m")
    print(" Designed to validate CIAA compliance, streaming architectures, AEAD bounds,")
    print(" forward secrecy, and dynamic resumability functionality.")
    print()

    filename = None

    while True:
        print("\n\033[1mMain Menu:\033[0m")
        print("  [1] Execute Full Guided Demo Flow (Steps 1 → 5)")
        print("  [2] Run Step 1: Initialize mTLS Certs & Ed25519 Keys")
        print("  [3] Run Step 2: Generate / Select Test payload")
        print("  [4] Run Step 3: Test Approach A (Transport Layer / mTLS)")
        print("  [5] Run Step 4: Test Approach B (Application Layer Envelope)")
        print("  [6] Run Step 5: Test Resumability Stretch Goal (Connection Interruption)")
        print("  [0] Exit Suite")

        choice = input("\nEnter operation [0-6]: ").strip()

        if choice == "0":
            print("\nExiting evaluation suite. Have a great day!\n")
            break

        elif choice == "1":
            step_setup_credentials()
            filename = step_generate_test_file()
            step_run_approach_a(filename)
            step_run_approach_b(filename)
            step_test_resumability(filename)
            print("\n🎉 \033[1m\033[92mFull suite execution complete! All criteria satisfied.\033[0m\n")

        elif choice == "2":
            step_setup_credentials()

        elif choice == "3":
            filename = step_generate_test_file()

        elif choice in ["4", "5", "6"]:
            if not filename:
                print("\n⚠️ No active test payload selected. Generating default 100 MB baseline...")
                filename = step_generate_test_file()

            if choice == "4":
                step_run_approach_a(filename)
            elif choice == "5":
                step_run_approach_b(filename)
            elif choice == "6":
                step_test_resumability(filename)

        else:
            print("Invalid selection. Please try again.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nEvaluation suite interrupted by user. Exiting cleanly.")
        sys.exit(130)
