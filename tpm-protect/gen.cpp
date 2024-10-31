#include <windows.h>
#include <ncrypt.h>
#include <iostream>
#include <fstream>
#include <ctime>
#include <string>

#pragma comment(lib, "ncrypt.lib")

void GenerateAndEncrypt() {
    NCRYPT_PROV_HANDLE provHandle = NULL;
    NCRYPT_KEY_HANDLE keyHandle = NULL;
    NCRYPT_KEY_HANDLE publicKeyHandle = NULL;
    DWORD keyLength = 2048;
    SECURITY_STATUS status;

    // Step 1: Open the TPM provider
    status = NCryptOpenStorageProvider(&provHandle, MS_PLATFORM_CRYPTO_PROVIDER, 0);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to open TPM provider. Error code: " << std::hex << status << std::endl;
        return;
    }
    std::cout << "Successfully opened TPM provider." << std::endl;

    // Step 2: Create a new RSA key pair (overwrite if exists)
    status = NCryptCreatePersistedKey(provHandle, &keyHandle, BCRYPT_RSA_ALGORITHM, L"TestRSAKey", 0, NCRYPT_OVERWRITE_KEY_FLAG);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to create persisted key. Error code: " << std::hex << status << std::endl;
        NCryptFreeObject(provHandle);
        return;
    }

    // Set the key length
    if (NCryptSetProperty(keyHandle, NCRYPT_LENGTH_PROPERTY, (PBYTE)&keyLength, sizeof(keyLength), 0) != ERROR_SUCCESS) {
        std::cerr << "Failed to set key length." << std::endl;
        NCryptFreeObject(keyHandle);
        NCryptFreeObject(provHandle);
        return;
    }

    // Finalize the key
    status = NCryptFinalizeKey(keyHandle, 0);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to finalize key. Error code: " << std::hex << status << std::endl;
        NCryptFreeObject(keyHandle);
        NCryptFreeObject(provHandle);
        return;
    }

    std::cout << "RSA key pair created successfully." << std::endl;

    // Step 3: Export the public key and import it to get a public key handle
    BYTE exportedKey[1024];
    DWORD exportedKeySize = 0;
    status = NCryptExportKey(keyHandle, NULL, BCRYPT_RSAPUBLIC_BLOB, NULL, exportedKey, sizeof(exportedKey), &exportedKeySize, 0);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to export public key. Error code: " << std::hex << status << std::endl;
        NCryptFreeObject(keyHandle);
        NCryptFreeObject(provHandle);
        return;
    }

    status = NCryptImportKey(provHandle, NULL, BCRYPT_RSAPUBLIC_BLOB, NULL, &publicKeyHandle, exportedKey, exportedKeySize, 0);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to import public key. Error code: " << std::hex << status << std::endl;
        NCryptFreeObject(keyHandle);
        NCryptFreeObject(provHandle);
        return;
    }
    std::cout << "Public key handle obtained successfully." << std::endl;

    // Step 4: Encrypt data using the public key

    // Get current time safely using ctime_s
    std::time_t currentTime = std::time(nullptr);
    char timeString[26];
    ctime_s(timeString, sizeof(timeString), &currentTime);

    // Remove newline character from time string
    std::string timeStr(timeString);
    timeStr.erase(std::remove(timeStr.begin(), timeStr.end(), '\n'), timeStr.end());

    const BYTE* dataToEncrypt = reinterpret_cast<const BYTE*>(timeStr.c_str());
    DWORD dataToEncryptSize = static_cast<DWORD>(timeStr.size());

    BYTE* encryptedData = nullptr;
    DWORD encryptedDataSize = 0;

    // Determine the buffer size for encryption
    status = NCryptEncrypt(publicKeyHandle, (PBYTE)dataToEncrypt, dataToEncryptSize, NULL, NULL, 0, &encryptedDataSize, NCRYPT_PAD_PKCS1_FLAG);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to calculate encrypted data size. Error code: " << std::hex << status << std::endl;
        NCryptFreeObject(publicKeyHandle);
        NCryptFreeObject(keyHandle);
        NCryptFreeObject(provHandle);
        return;
    }

    // Allocate buffer and perform encryption
    encryptedData = new BYTE[encryptedDataSize];
    status = NCryptEncrypt(publicKeyHandle, (PBYTE)dataToEncrypt, dataToEncryptSize, NULL, encryptedData, encryptedDataSize, &encryptedDataSize, NCRYPT_PAD_PKCS1_FLAG);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to encrypt data. Error code: " << std::hex << status << std::endl;
        delete[] encryptedData;
        NCryptFreeObject(publicKeyHandle);
        NCryptFreeObject(keyHandle);
        NCryptFreeObject(provHandle);
        return;
    }

    std::cout << "Data encrypted successfully." << std::endl;

    // Save the encrypted data to a file
    std::ofstream outFile("C:\\Users\\10544\\Desktop\\TLS\\tpm-c\\encrypted_data.bin", std::ios::binary);
    outFile.write((char*)encryptedData, encryptedDataSize);
    outFile.close();

    // Cleanup
    delete[] encryptedData;
    NCryptFreeObject(publicKeyHandle);
    NCryptFreeObject(keyHandle);
    NCryptFreeObject(provHandle);
}

int main() {
    GenerateAndEncrypt();
    return 0;
}
