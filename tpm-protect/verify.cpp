// Program2_Decrypt.cpp

#include <windows.h>
#include <ncrypt.h>
#include <iostream>
#include <fstream>

#pragma comment(lib, "ncrypt.lib")

void DecryptWithPrivateKey() {
    NCRYPT_PROV_HANDLE provHandle = NULL;
    NCRYPT_KEY_HANDLE privateKeyHandle = NULL;
    SECURITY_STATUS status;

    // Step 1: Open the TPM provider
    status = NCryptOpenStorageProvider(&provHandle, MS_PLATFORM_CRYPTO_PROVIDER, 0);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to open TPM provider. Error code: " << std::hex << status << std::endl;
        return;
    }
    std::cout << "Successfully opened TPM provider." << std::endl;

    // Step 2: Open the existing persisted key to get the private key handle
    status = NCryptOpenKey(provHandle, &privateKeyHandle, L"TestRSAKey", 0, 0);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to open private key. Error code: " << std::hex << status << std::endl;
        NCryptFreeObject(provHandle);
        return;
    }
    std::cout << "Private key handle obtained successfully." << std::endl;

    // Step 3: Load the encrypted data from the file
    std::ifstream inFile("C:\\Users\\10544\\Desktop\\TLS\\tpm-c\\encrypted_data.bin", std::ios::binary);
    if (!inFile) {
        std::cerr << "Failed to open encrypted data file." << std::endl;
        NCryptFreeObject(privateKeyHandle);
        NCryptFreeObject(provHandle);
        return;
    }
    inFile.seekg(0, std::ios::end);
    size_t encryptedDataSize = inFile.tellg();
    inFile.seekg(0, std::ios::beg);

    BYTE* encryptedData = new BYTE[encryptedDataSize];
    inFile.read((char*)encryptedData, encryptedDataSize);
    inFile.close();

    // Step 4: Decrypt data using the private key
    BYTE* decryptedData = new BYTE[encryptedDataSize];
    DWORD decryptedDataSize = 0;

    status = NCryptDecrypt(privateKeyHandle, encryptedData, encryptedDataSize, NULL, decryptedData, encryptedDataSize, &decryptedDataSize, NCRYPT_PAD_PKCS1_FLAG);
    if (status != ERROR_SUCCESS) {
        std::cerr << "Failed to decrypt data. Error code: " << std::hex << status << std::endl;
        delete[] encryptedData;
        delete[] decryptedData;
        NCryptFreeObject(privateKeyHandle);
        NCryptFreeObject(provHandle);
        return;
    }

    std::cout << "Decrypted data: ";
    for (DWORD i = 0; i < decryptedDataSize; ++i) {
        printf("%c", decryptedData[i]);
    }
    std::cout << std::endl;

    // Cleanup
    delete[] encryptedData;
    delete[] decryptedData;
    NCryptFreeObject(privateKeyHandle);
    NCryptFreeObject(provHandle);
}

int main() {
    DecryptWithPrivateKey();
    return 0;
}
