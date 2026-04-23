import base64
import time
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import argparse
import json
import sys
from keygen import generate_rsa_keys
from encrypt import encrypt_message
from decrypt import decrypt_message
from sign import sign_message
from load_keys import load_private, load_public

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--action', choices=['keygen', 'send', 'receive'], required=True)
    p.add_argument('--msg', help='Message texte à envoyer')
    args = p.parse_args()

    if args.action == 'keygen':
        generate_rsa_keys()
        print("Clés générées.")

    elif args.action == 'send':
        priv = load_private('private.pem')
        pub = load_public('public.pem')
        # Chiffrement
        pkt = encrypt_message(args.msg, pub)
        # 2. Signature (On signe le ciphertext brut)
        pkt['signature'] = sign_message(pkt['ciphertext'].encode(), priv)
        pkt['timestamp'] = time.time() 
        # 3. Sauvegarde propre
        with open('msg.json', 'w', encoding='utf-8') as f:
            json.dump(pkt, f, indent=4)
        print("Succès : Message envoyé dans msg.json")

    elif args.action == 'receive':
        try:
            priv = load_private('private.pem')
            pub = load_public('public.pem')
            with open('msg.json', 'r', encoding='utf-8') as f:
                pkt = json.load(f)
            
            # Vérification de la signature sur le ciphertext exact
            from verify import verify_signature
            if not verify_signature(pkt['ciphertext'].encode(), pkt['signature'], pub):
                print("Erreur : Signature invalide !")
                return

            # Déchiffrement direct
            else:
                aes_key = priv.decrypt(base64.b64decode(pkt['enc_aes_key']), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
                aesgcm = AESGCM(aes_key)
                clear = aesgcm.decrypt(base64.b64decode(pkt['nonce']), base64.b64decode(pkt['ciphertext']), None).decode()
                print(f"Message reçu et vérifié : {clear}")
            

        except Exception as e:
            print(f"Erreur : {e}")
if __name__ == '__main__':  main ()
