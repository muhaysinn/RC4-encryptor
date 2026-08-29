#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <cstdint>

class RC4 {
private:
    std::vector<uint8_t> S;
    size_t i = 0;
    size_t j = 0;

    void ksa(const std::vector<uint8_t>& key) {
        S.resize(256);
        for (int k = 0; k < 256; ++k) {
            S[k] = static_cast<uint8_t>(k);
        }
        size_t j_idx = 0;
        for (size_t k = 0; k < 256; ++k) {
            j_idx = (j_idx + S[k] + key[k % key.size()]) % 256;
            std::swap(S[k], S[j_idx]);
        }
    }

    uint8_t prga_next_byte() {
        i = (i + 1) % 256;
        j = (j + S[i]) % 256;
        std::swap(S[i], S[j]);
        return S[(S[i] + S[j]) % 256];
    }

public:
    explicit RC4(const std::vector<uint8_t>& key) {
        ksa(key);
    }

    void process(std::vector<uint8_t>& data) {
        for (size_t k = 0; k < data.size(); ++k) {
            data[k] ^= prga_next_byte();
        }
    }
};

bool readFile(const std::string& filename, std::vector<uint8_t>& buffer) {
    std::ifstream file(filename, std::ios::binary);
    if (!file.is_open()) return false;
    file.seekg(0, std::ios::end);
    std::streamsize size = file.tellg();
    file.seekg(0, std::ios::beg);
    buffer.resize(size);
    return static_cast<bool>(file.read(reinterpret_cast<char*>(buffer.data()), size));
}

bool writeFile(const std::string& filename, const std::vector<uint8_t>& buffer) {
    std::ofstream file(filename, std::ios::binary | std::ios::trunc);
    if (!file.is_open()) return false;
    return static_cast<bool>(file.write(reinterpret_cast<const char*>(buffer.data()), buffer.size()));
}

int main() {
    const std::string filename = "file.txt";
    const std::string keyString = "SecretAssignmentKey2026";
    std::vector<uint8_t> key(keyString.begin(), keyString.end());

    std::vector<uint8_t> buffer;
    if (!readFile(filename, buffer)) {
        std::cerr << "[-] Error: Could not read " << filename << std::endl;
        return 1;
    }

    RC4 rc4(key);
    rc4.process(buffer);

    if (!writeFile(filename, buffer)) {
        std::cerr << "[-] Error: Could not write decrypted data to " << filename << std::endl;
        return 1;
    }

    std::cout << "[+] Successfully decrypted and restored " << filename << std::endl;
    return 0;
}

