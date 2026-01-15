import random
from random import randrange
import asyncio
from tkinter.scrolledtext import ScrolledText
import tkinter as tk
import time

class RSA:
    async def exec(self):
        self.window = Window(asyncio.get_event_loop())
        await self.window.createWindow()

class Window(tk.Tk):
    def __init__(self, loop):
        self.loop = loop
        self.root = tk.Tk()
        self.app_closing = False
    
    def __exit__(self):
        self.destroy()
    
    # Erstellt das Fenster
    async def createWindow(self):
        start_time = time.time()
        
        # Frames für das Fenster
        frame_left = tk.Frame(self.root, width=400, height=500, bg="#454545")
        frame_left.grid(row=0, column=0)
        frame_left.pack_propagate(False)
        frame_Out = tk.Frame(self.root, width=700, height=500, bg="#454545")
        frame_Out.grid(row=0, column=1)
        frame_Out.pack_propagate(False)
        
        # Labels
        lableL = tk.Label(frame_left, text="RSA", bg="#a3a3a3")
        lableL.pack()
        lable_Out = tk.Label(frame_Out, text="Output", bg="#a3a3a3")
        lable_Out.pack()
        
        # Konsole
        self.st = ScrolledText(frame_Out)
        self.st.pack()
        self.st.config(width=95, state="disabled")
        
        # Eingabefeld für die Schlüsselgröße
        key_size_entry = tk.Entry(frame_left)
        key_size_entry.pack(padx=10, pady=10)
        key_size_entry.insert(0, "1024")
        tk.Button(frame_left, text="Generate Keys", cursor="hand2", command=lambda: self.loop.create_task(self.generate_keys(int(key_size_entry.get())))).pack(padx=10, pady=10)
        
        # Eingabefeld dür die Nachricht
        message_entry = tk.Entry(frame_left)
        message_entry.pack(padx=10, pady=10)
        message_entry.insert(0, "Enter Message")
        
        # Buttons
        tk.Button(frame_left, text="Encrypt Message", cursor="hand2", command=lambda: self.loop.create_task(self.encrypt(message_entry.get(), self.public_key))).pack(padx=10, pady=10)
        tk.Button(frame_left, text="Decrypt Message", cursor="hand2", command=lambda: self.loop.create_task(self.decrypt(self.ciphertext, self.private_key))).pack(padx=10, pady=10)
        
        tk.Button(frame_left, text="Sign Message", cursor="hand2", command=lambda: self.loop.create_task(self.signiture(message_entry.get(), self.private_key))).pack(padx=10, pady=10)
        tk.Button(frame_left, text="Verify Message", cursor="hand2", command=lambda: self.loop.create_task(self.verify(message_entry.get(), self.signed_blocks, self.public_key))).pack(padx=10, pady=10)
        tk.Button(frame_left, text="Close", cursor="hand2", command=lambda: self.loop.create_task(self.close_app())).pack(padx=10, pady= 10)
        
        self.loop.create_task(self.writeToConsole(f"Fenster erstellt in: {time.time() - start_time}s\n"))
        
        while not self.app_closing:
            self.root.update()
            await asyncio.sleep(0)
    
    # Schließt die App
    async def close_app(self):
        self.app_closing = True
        self.root.destroy()
    
    # Berechnet die Gültigkeit einer Primzahl mittels bit manipulation
    async def prime_test(self, n, a):
        exp = n - 1
        while not exp & 1:
            exp >>= 1
        if pow(a, exp, n) == 1:
            return True
        while exp < n - 1:
            if pow(a, exp, n) == n - 1:
                return True
            exp <<= 1
        return False
    
    # Prüft eine Primzahl nach deren Gültigkeit mittels des Miller Rabin Algorithumses mit standardmäßigen 40 durchläufen und ruft dafür prime_test auf
    async def miller_rabin(self, n, r=40):
        for _ in range(r):
            a = randrange(2, n - 1)
            prime_test_task = self.loop.create_task(self.prime_test(n, a))
            await prime_test_task
            prime_test = prime_test_task.result()
            if not prime_test:
                return False
        return True
    
    # Generiert eine Primzahl und prüft diese mittels des Miller Rabin Algorithmuses 
    async def generate_prime(self, key_size):
        start_time = time.time()
        while True:
            a = (randrange(1 << key_size - 1, 1 << key_size) << 1) + 1
            start_time_miller_rabin = time.time()
            miller_rabin_task = self.loop.create_task(self.miller_rabin(a))
            await miller_rabin_task
            miller_rabin = miller_rabin_task.result()
            if miller_rabin:
                await self.loop.create_task(self.writeToConsole(f"Miller Rabin Test beendet in: {time.time() - start_time_miller_rabin}s\n"))
                self.loop.create_task(self.writeToConsole(f"Primzahl generiert in: {time.time() - start_time}s\n"))
                return a
    
    # Funktion um die Keys zu generieren
    async def generate_keys(self, key_size):
        start_time = time.time()
        await self.loop.create_task(self.writeToConsole("Die Keys werden Generiert...\n"))
        
        task1 = self.loop.create_task(self.generate_prime(key_size))
        task2 = self.loop.create_task(self.generate_prime(key_size))
        await task1
        await task2
        p = task1.result()
        q = task2.result()
        
        n = p * q
        phi_n = (p-1) * (q-1)
        
        e = random.randint(3, phi_n-1)
        task3 = self.loop.create_task(self.ggt(e, phi_n))
        await task3
        ggt = task3.result()
        start_time_ggt = time.time()
        while ggt != 1:
            e = random.randint(3, phi_n-1)
            task3 = self.loop.create_task(self.ggt(e, phi_n))
            await task3
            ggt = task3.result()
        await self.loop.create_task(self.writeToConsole(f"GGT berechnet in: {time.time() - start_time_ggt}s\n"))
        
        task4 = self.loop.create_task(self.mod_inverse(e, phi_n))
        await task4
        d = task4.result()
        
        self.public_key = (e, n)
        self.private_key = (d, n)
        
        #await self.loop.create_task(self.writeToConsole(f"Public Key: {e} \n"))
        #await self.loop.create_task(self.writeToConsole(f"Private Key: {d}\n"))
        
        await self.loop.create_task(self.writeToConsole(f"Der Öffentliche Schlüsses ist {e.bit_length()} bits ({(e.bit_length() + 7) // 8} byts) groß\n"))
        await self.loop.create_task(self.writeToConsole(f"Der Private Schlüsses ist {d.bit_length()} bits ({(d.bit_length() + 7) // 8} byts) groß\n"))
        await self.loop.create_task(self.writeToConsole(f"Die Keys wurden generiert in: {time.time() - start_time}s\n"))
    
    # Verschlüsselt die Nachricht
    async def encrypt(self, message, public_key):
        self.loop.create_task(self.writeToConsole(f"\nEncrypting...\n"))
        start_time = time.time()
        e, n = public_key
        message_encoded = [ord(c) for c in message]
        self.ciphertext = [pow(c, e, n)  for c in message_encoded]
        
        self.loop.create_task(self.writeToConsole(f"Chiphertext: {self.ciphertext}\n"))
        self.loop.create_task(self.writeToConsole(f"\nEncryption beendet in: {time.time() - start_time}s\n"))
    
    async def decrypt(self, ciphertext, private_key):
        start_time = time.time()
        self.loop.create_task(self.writeToConsole(f"\nDecrypting...\n"))
        d, n = private_key
        message_encoded = [pow(c, d, n) for c in ciphertext]
        
        message = "".join(chr(c) for c in message_encoded)
        
        self.loop.create_task(self.writeToConsole(f"Nachricht decryptet: {message}\n"))
        self.loop.create_task(self.writeToConsole(f"\nDecryption beendet in: {time.time() - start_time}s\n"))
    
    async def split_into_blocks(self, message, block_size):
        blocks = [message[i : i + block_size] for i in range(0, len(message), block_size)]
        return blocks
    
    def encrypt_block(self, block, d, n):
        block_int = int.from_bytes(block.encode("utf-8"), byteorder="big")
        encrypted_block_int = pow(block_int, d, n)
        return encrypted_block_int
    
    # Signiert die Nachricht
    async def sign(self, message, private_key):
        d, n = private_key
        block_size = ((n.bit_length() - 1) // 8)
        if len(message) <= block_size:
            return [self.encrypt_block(message, d, n)]
        else:
            blocks_task = self.loop.create_task(self.split_into_blocks(message, block_size))
            await blocks_task
            blocks = blocks_task.result()
            signed_blocks = [self.encrypt_block(block, d, n) for block in blocks]
            return signed_blocks
    
    async def signiture(self, message, private_key):
        start_time = time.time()
        self.loop.create_task(self.writeToConsole(f"\nDie Nachricht wird signiert...\n"))
        sign_task = self.loop.create_task(self.sign(message, private_key))
        await sign_task
        self.signed_blocks = sign_task.result()
        self.loop.create_task(self.writeToConsole(f"Signing beendet in: {time.time() - start_time}s\n"))
    
    # Entschlüsselt und entcoded den block
    def decrypt_block(self, signed_block, e, n):
        decrypted_block_int = pow(signed_block, e, n)
        decrypted_block_bytes = decrypted_block_int.to_bytes((decrypted_block_int.bit_length() + 7) // 8, byteorder="big")
        return decrypted_block_bytes.decode("utf-8")
    
    # Verknüpft die Blöcke, verifiziert die Nachricht und vergleicht sie mit der ursprünglichen Nahricht
    async def verify(self, message, signed_blocks, public_key):
        start_time = time.time()
        self.loop.create_task(self.writeToConsole(f"\nDie Nachricht wird verifiziert...\n"))
        e, n = public_key
        decrypted_blocks = [
            self.decrypt_block(signed_block, e, n) for signed_block in signed_blocks
            ]
        decrypted_message = "".join(decrypted_blocks)
        if decrypted_message == message:
            self.loop.create_task(self.writeToConsole(f"Die Nachricht wurde verifiziert: {message}\n"))
            self.loop.create_task(self.writeToConsole(f"Verifying beendet in: {time.time() - start_time}s\n"))
        else:
            self.loop.create_task(self.writeToConsole(f"Die Nachricht wurde nicht verifiziert: {message}\n"))
            self.loop.create_task(self.writeToConsole(f"Verifying beendet in: {time.time() - start_time}s\n"))
    
    async def ggt(self, e, phi_n):
        rest = e % phi_n
        while rest != 0:
            e = phi_n
            phi_n = rest
            rest = e % phi_n
        return phi_n
    
    async def mod_inverse(self, e, phi_n):
        start_time = time.time() 
        inv = pow(e, -1, phi_n)
        self.loop.create_task(self.writeToConsole(f"Inverse berechnet in: {time.time() - start_time}\n"))
        return inv
    
    
    # Square and Multiply Algorithmus
    async def sam(self, base, exponent):
        start_time = time.time()
        result = 1
        mask = 1 << exponent.bit_length()
        while mask:
            result *= result
            if exponent & mask:
                result *= base
            mask >>= 1
            self.loop.create_task(self.writeToConsole(f"Sqare and Mulitply beendet in: {time.time() - start_time}s\n"))
        return result
    
    
    async def writeToConsole(self, text):
        self.st.config(state="normal")
        self.st.insert("end", text)
        self.st.yview("end")
        self.st.config(state="disabled")
        self.root.update()
        await asyncio.sleep(0)

if (__name__ == "__main__"):
    asyncio.run(RSA().exec())