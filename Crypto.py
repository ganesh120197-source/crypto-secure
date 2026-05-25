import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature
import os

# --- Core Crypto Logic ---

SEPARATOR = b"<<SIGNATURE>>"

def load_key(path):
    with open(path, "rb") as key_file:
        return key_file.read()

def encrypt_message(message, private_key_bytes, public_key_bytes):
    private_key = serialization.load_pem_private_key(private_key_bytes, password=None)
    public_key = serialization.load_pem_public_key(public_key_bytes)

    encrypted = public_key.encrypt(
        message.encode(),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    signature = private_key.sign(
        encrypted,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

    return encrypted, signature

def decrypt_message(encrypted, signature, private_key_bytes, public_key_bytes):
    private_key = serialization.load_pem_private_key(private_key_bytes, password=None)
    public_key = serialization.load_pem_public_key(public_key_bytes)

    public_key.verify(
        signature,
        encrypted,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

    decrypted = private_key.decrypt(
        encrypted,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )

    return decrypted.decode()

def browse_file(entry_field):
    path = filedialog.askopenfilename()
    if path:
        entry_field.delete(0, tk.END)
        entry_field.insert(0, path)

def browse_directory(entry_field):
    path = filedialog.askdirectory()
    if path:
        entry_field.delete(0, tk.END)
        entry_field.insert(0, path)

def display_key_content(path, text_widget):
    try:
        with open(path, "rb") as f:
            content = f.read().decode()
            text_widget.config(state=tk.NORMAL)
            text_widget.delete("1.0", tk.END)
            text_widget.insert(tk.END, content)
            text_widget.config(state=tk.DISABLED)
    except Exception as e:
        messagebox.showerror("Key Display Error", str(e))

def encrypt_text():
    try:
        secret_text = secret_text_area.get("1.0", tk.END).strip()
        priv_path = private_key_entry.get()
        pub_path = public_key_entry.get()
        out_dir = output_dir_entry.get()

        if not all([secret_text, priv_path, pub_path, out_dir]):
            messagebox.showerror("Missing Info", "All fields must be filled.")
            return

        if not messagebox.askyesno("Confirm", "Are you sure you want to encrypt the message now?"):
            return

        priv_bytes = load_key(priv_path)
        pub_bytes = load_key(pub_path)

        encrypted, signature = encrypt_message(secret_text, priv_bytes, pub_bytes)

        out_path = os.path.join(out_dir, "encrypted_output.bin")
        with open(out_path, "wb") as f:
            f.write(encrypted + SEPARATOR + signature)

        messagebox.showinfo("Success", f"Encrypted file saved to:\n{out_path}")
    except Exception as e:
        messagebox.showerror("Error", str(e))

def decrypt_file():
    try:
        file_path = filedialog.askopenfilename(title="Select Encrypted File")
        if not file_path:
            return

        priv_path = private_key_entry.get()
        pub_path = public_key_entry.get()

        if not priv_path or not pub_path:
            messagebox.showerror("Missing Keys", "Please select both private and public keys.")
            return

        priv_bytes = load_key(priv_path)
        pub_bytes = load_key(pub_path)

        with open(file_path, "rb") as f:
            content = f.read()
            if SEPARATOR not in content:
                raise ValueError("Invalid format in encrypted file.")
            encrypted, signature = content.split(SEPARATOR)

        decrypted = decrypt_message(encrypted, signature, priv_bytes, pub_bytes)

        secret_text_area.delete("1.0", tk.END)
        secret_text_area.insert(tk.END, decrypted)

        messagebox.showinfo("Success", "Decryption completed successfully.")
    except InvalidSignature:
        messagebox.showerror("Signature Error", "Signature is invalid. File may be tampered.")
    except Exception as e:
        messagebox.showerror("Error", str(e))

# --- GUI Layout ---

root = tk.Tk()
root.title("Encryption Texts")
root.configure(bg="#ccd2d6")

tk.Label(root, text="Enter Your Secrets Text:", bg="#ccd2d6").pack(pady=5)
secret_text_area = scrolledtext.ScrolledText(root, width=60, height=10)
secret_text_area.pack(padx=10)

tk.Label(root, text="Select Your Private Key:", bg="#ccd2d6").pack()
private_key_entry = tk.Entry(root, width=60)
private_key_entry.pack(padx=10)
tk.Button(root, text="Browse", command=lambda: [browse_file(private_key_entry), display_key_content(private_key_entry.get(), private_key_display)]).pack()
private_key_display = scrolledtext.ScrolledText(root, width=60, height=7)
private_key_display.pack(padx=10)
private_key_display.config(state=tk.DISABLED)

tk.Label(root, text="Select Receiver Public Key:", bg="#ccd2d6").pack()
public_key_entry = tk.Entry(root, width=60)
public_key_entry.pack(padx=10)
tk.Button(root, text="Browse", command=lambda: [browse_file(public_key_entry), display_key_content(public_key_entry.get(), public_key_display)]).pack()
public_key_display = scrolledtext.ScrolledText(root, width=60, height=7)
public_key_display.pack(padx=10)
public_key_display.config(state=tk.DISABLED)

tk.Label(root, text="Open Output File Directory:", bg="#ccd2d6").pack()
output_dir_entry = tk.Entry(root, width=60)
output_dir_entry.pack(padx=10)
tk.Button(root, text="Browse", command=lambda: browse_directory(output_dir_entry)).pack()

frame = tk.Frame(root, bg="#ccd2d6")
frame.pack(pady=10)

tk.Button(frame, text="Encryption Text", command=encrypt_text, width=20).pack(side=tk.LEFT, padx=5)
tk.Button(frame, text="Decrypt Encrypted File", command=decrypt_file, width=25).pack(side=tk.LEFT, padx=5)

tk.Button(root, text="Close", command=root.quit, width=20).pack(pady=5)

root.mainloop()
