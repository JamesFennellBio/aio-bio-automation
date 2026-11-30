package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"os"

	"golang.org/x/crypto/argon2"
)

func RestEncryptor(phrase []byte) {


	home, err := os.UserHomeDir()
	keypath := os.JoinPath(home, ".biovault", "Mkey.dat")
	saltpath := os.JoinPath(home, ".biovault", "Msalt.txt")
	key, err := os.ReadFile(keypath)
	salt, err := os.ReadFile(saltpath)
//creating the file paths above
	input := //input
	prekey := sha256(input, salt)
	userkey := argon2.IDKey(prekey, salt, 1, 2*1024*1024, 4, 32)


//check for existing keys, if none exist create them below


	cipherBlock, err := aes.NewCipher(userkey)

	if len(salt) == 0 {
		salt = make([]byte, 32)
		rand.Read(salt)
		err := os.WriteFile(saltpath, salt, 0600)
	}
	if len(key) == 0 {
		mKey := make([]byte, 32)
		rand.Read(mKey)
		kek, err := cipher.NewGCMWithRandomNonce(cipherBlock)
		sealedMK := gcm.seal(nil, nil, kek, nil)

		err := os.WriteFile(keypath, sealedMK, 0600)
		if err != nil {
			return err
		}
	}



	//input


}

	//uk :=
func RestDecryptor(){

}


func main() {
	RestCryptor([]byte("my-test-passphrase"))
}


