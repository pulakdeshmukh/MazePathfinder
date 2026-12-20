// ============================================================
// Project 2: Caesar / Vigenère Cipher Suite
// OOP: Cipher base class, inheritance per cipher type
// DSA: string ops, frequency map for cryptanalysis
// Domain: Cybersecurity / Cryptography
// ============================================================

#include <iostream>
#include <string>
#include <map>
#include <vector>
#include <algorithm>
#include <iomanip>
#include <cctype>
using namespace std;

// ---------- Abstract Base Cipher ----------
class Cipher {
protected:
    string name;
public:
    Cipher(const string& n) : name(n) {}
    virtual string encrypt(const string& plaintext) = 0;
    virtual string decrypt(const string& ciphertext) = 0;
    virtual ~Cipher() {}

    string getName() const { return name; }

    void printResult(const string& original, const string& result, bool encrypting) {
        cout << "\n[" << name << "] " << (encrypting ? "Encryption" : "Decryption") << "\n";
        cout << "  " << (encrypting ? "Plaintext " : "Ciphertext") << ": " << original << "\n";
        cout << "  " << (encrypting ? "Ciphertext" : "Plaintext ") << ": " << result << "\n";
    }
};

// ---------- Caesar Cipher ----------
class CaesarCipher : public Cipher {
private:
    int shift;

public:
    CaesarCipher(int s) : Cipher("Caesar Cipher"), shift(((s % 26) + 26) % 26) {}

    string encrypt(const string& plaintext) override {
        string result = plaintext;
        for (char& c : result) {
            if (isupper(c)) c = 'A' + (c - 'A' + shift) % 26;
            else if (islower(c)) c = 'a' + (c - 'a' + shift) % 26;
        }
        return result;
    }

    string decrypt(const string& ciphertext) override {
        string result = ciphertext;
        for (char& c : result) {
            if (isupper(c)) c = 'A' + ((c - 'A' - shift + 26) % 26);
            else if (islower(c)) c = 'a' + ((c - 'a' - shift + 26) % 26);
        }
        return result;
    }

    // Brute-force all 25 shifts
    void bruteForce(const string& ciphertext) {
        cout << "\n[Caesar] Brute Force Attack on: " << ciphertext << "\n";
        cout << string(50, '-') << "\n";
        for (int s = 1; s <= 25; s++) {
            CaesarCipher c(s);
            cout << "  Shift " << setw(2) << s << ": " << c.decrypt(ciphertext) << "\n";
        }
    }
};

// ---------- ROT13 Cipher (special Caesar) ----------
class ROT13Cipher : public CaesarCipher {
public:
    ROT13Cipher() : CaesarCipher(13) {
        name = "ROT13 Cipher";
    }
    // ROT13 is its own inverse, so encrypt == decrypt
};

// ---------- Vigenère Cipher ----------
class VigenereCipher : public Cipher {
private:
    string key;

    string normalizeKey(const string& text) const {
        string nk = "";
        int j = 0;
        for (char c : text) {
            if (isalpha(c)) {
                nk += toupper(key[j % key.size()]);
                j++;
            } else {
                nk += c;
            }
        }
        return nk;
    }

public:
    VigenereCipher(const string& k) : Cipher("Vigenère Cipher") {
        for (char c : k)
            if (isalpha(c)) key += toupper(c);
    }

    string encrypt(const string& plaintext) override {
        string result = plaintext;
        int ki = 0;
        for (char& c : result) {
            if (isalpha(c)) {
                char base = isupper(c) ? 'A' : 'a';
                int shift = key[ki % key.size()] - 'A';
                c = base + (c - base + shift) % 26;
                ki++;
            }
        }
        return result;
    }

    string decrypt(const string& ciphertext) override {
        string result = ciphertext;
        int ki = 0;
        for (char& c : result) {
            if (isalpha(c)) {
                char base = isupper(c) ? 'A' : 'a';
                int shift = key[ki % key.size()] - 'A';
                c = base + ((c - base - shift + 26) % 26);
                ki++;
            }
        }
        return result;
    }

    string getKey() const { return key; }
};

// ---------- Frequency Analyzer ----------
class FrequencyAnalyzer {
public:
    static void analyze(const string& text) {
        map<char, int> freq;
        int total = 0;
        for (char c : text) {
            if (isalpha(c)) {
                freq[toupper(c)]++;
                total++;
            }
        }

        // Sort by frequency descending
        vector<pair<int, char>> sorted;
        for (auto& p : freq) sorted.push_back({p.second, p.first});
        sort(sorted.rbegin(), sorted.rend());

        cout << "\n[Frequency Analysis]\n";
        cout << string(40, '-') << "\n";
        cout << "  Total letters: " << total << "\n";
        cout << "  Letter | Count | Frequency | Bar\n";
        cout << "  " << string(36, '-') << "\n";
        for (auto& p : sorted) {
            double pct = (double)p.first / total * 100.0;
            int barLen = (int)(pct / 2);
            cout << "    " << p.second << "    |  " << setw(3) << p.first
                 << "  |  " << fixed << setprecision(1) << setw(5) << pct << "%  | "
                 << string(barLen, '#') << "\n";
        }
        cout << "\n  Most common (English): E T A O I N S H R\n";
    }
};

// ---------- Main ----------
int main() {
    cout << "========================================\n";
    cout << "   Cipher Suite - Cybersecurity Tool\n";
    cout << "========================================\n";

    // --- Caesar Cipher ---
    cout << "\n--- CAESAR CIPHER (Shift 3) ---\n";
    CaesarCipher caesar(3);
    string msg1 = "Hello World This Is A Secret Message";
    string enc1 = caesar.encrypt(msg1);
    string dec1 = caesar.decrypt(enc1);
    caesar.printResult(msg1, enc1, true);
    caesar.printResult(enc1, dec1, false);

    // --- Brute Force ---
    caesar.bruteForce("Khoor Zruog");

    // --- ROT13 ---
    cout << "\n--- ROT13 CIPHER ---\n";
    ROT13Cipher rot13;
    string msg2 = "Attack at dawn";
    string enc2 = rot13.encrypt(msg2);
    string dec2 = rot13.decrypt(enc2);
    rot13.printResult(msg2, enc2, true);
    rot13.printResult(enc2, dec2, false);

    // --- Vigenère Cipher ---
    cout << "\n--- VIGENERE CIPHER (Key: CYBER) ---\n";
    VigenereCipher vig("CYBER");
    string msg3 = "Infiltrate the server at midnight";
    string enc3 = vig.encrypt(msg3);
    string dec3 = vig.decrypt(enc3);
    vig.printResult(msg3, enc3, true);
    vig.printResult(enc3, dec3, false);

    // --- Frequency Analysis ---
    cout << "\n--- FREQUENCY ANALYSIS ---\n";
    string longText = "The quick brown fox jumps over the lazy dog. "
                      "Pack my box with five dozen liquor jugs. "
                      "How vexingly quick daft zebras jump.";
    FrequencyAnalyzer::analyze(enc3 + longText);

    // --- Interactive Mode ---
    cout << "\n========================================\n";
    cout << "         Interactive Encryption\n";
    cout << "========================================\n";

    int choice;
    cout << "Choose cipher:\n 1. Caesar\n 2. Vigenere\n 3. ROT13\nEnter choice: ";
    cin >> choice;
    cin.ignore();

    string userMsg;
    cout << "Enter message: ";
    getline(cin, userMsg);

    if (choice == 1) {
        int sh;
        cout << "Enter shift (1-25): ";
        cin >> sh;
        CaesarCipher c(sh);
        string e = c.encrypt(userMsg);
        string d = c.decrypt(e);
        c.printResult(userMsg, e, true);
        c.printResult(e, d, false);
    } else if (choice == 2) {
        string k;
        cout << "Enter key (letters only): ";
        cin >> k;
        VigenereCipher v(k);
        string e = v.encrypt(userMsg);
        string d = v.decrypt(e);
        v.printResult(userMsg, e, true);
        v.printResult(e, d, false);
    } else {
        ROT13Cipher r;
        string e = r.encrypt(userMsg);
        r.printResult(userMsg, e, true);
    }

    return 0;
}