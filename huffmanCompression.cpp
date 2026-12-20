// ============================================================
// Project 7: File Compression Simulator (Huffman Coding)
// OOP: HuffmanNode, HuffmanTree, Compressor, Decompressor
// DSA: Min-Heap (priority_queue), frequency map, binary tree
// Domain: Foundational / Information Theory (ML-adjacent)
// ============================================================

#include <iostream>
#include <string>
#include <map>
#include <queue>
#include <vector>
#include <iomanip>
#include <algorithm>
#include <memory>
using namespace std;

// ---------- Huffman Node ----------
struct HuffmanNode {
    char character;
    int frequency;
    shared_ptr<HuffmanNode> left, right;
    bool isLeaf;

    // Leaf node
    HuffmanNode(char c, int f)
        : character(c), frequency(f), isLeaf(true) {}

    // Internal node
    HuffmanNode(int f, shared_ptr<HuffmanNode> l, shared_ptr<HuffmanNode> r)
        : character('\0'), frequency(f), left(l), right(r), isLeaf(false) {}

    bool operator>(const HuffmanNode& other) const {
        return frequency > other.frequency;
    }
};

// Comparator for priority queue (min-heap)
struct NodeCompare {
    bool operator()(const shared_ptr<HuffmanNode>& a,
                    const shared_ptr<HuffmanNode>& b) {
        if (a->frequency == b->frequency)
            return a->character > b->character;
        return a->frequency > b->frequency;
    }
};

// ---------- Huffman Tree ----------
class HuffmanTree {
private:
    shared_ptr<HuffmanNode> root;
    map<char, string> codes;
    map<string, char> reverseCodes;

    void generateCodes(shared_ptr<HuffmanNode> node, const string& prefix) {
        if (!node) return;
        if (node->isLeaf) {
            codes[node->character] = prefix.empty() ? "0" : prefix;
            reverseCodes[prefix.empty() ? "0" : prefix] = node->character;
            return;
        }
        generateCodes(node->left,  prefix + "0");
        generateCodes(node->right, prefix + "1");
    }

    void printTree(shared_ptr<HuffmanNode> node, const string& prefix, bool isLeft) const {
        if (!node) return;
        cout << prefix << (isLeft ? "|-- " : "|-- ");
        if (node->isLeaf) {
            char c = node->character;
            string display = (c == '\n') ? "\\n" : (c == ' ') ? "SPC" : string(1, c);
            cout << "'" << display << "' (" << node->frequency << "): "
                 << codes.at(node->character) << "\n";
        } else {
            cout << "[" << node->frequency << "]\n";
        }
        printTree(node->left,  prefix + (isLeft ? "|   " : "    "), true);
        printTree(node->right, prefix + (isLeft ? "|   " : "    "), false);
    }

public:
    void build(const map<char, int>& frequencies) {
        priority_queue<shared_ptr<HuffmanNode>,
                       vector<shared_ptr<HuffmanNode>>,
                       NodeCompare> minHeap;

        for (auto& p : frequencies)
            minHeap.push(make_shared<HuffmanNode>(p.first, p.second));

        // Edge case: single character
        if (minHeap.size() == 1) {
            auto only = minHeap.top(); minHeap.pop();
            root = make_shared<HuffmanNode>(only->frequency,
                                            only, nullptr);
        } else {
            while (minHeap.size() > 1) {
                auto left  = minHeap.top(); minHeap.pop();
                auto right = minHeap.top(); minHeap.pop();
                auto parent = make_shared<HuffmanNode>(
                    left->frequency + right->frequency, left, right);
                minHeap.push(parent);
            }
            root = minHeap.top();
        }
        generateCodes(root, "");
    }

    string encode(const string& text) const {
        string bits = "";
        for (char c : text) {
            auto it = codes.find(c);
            if (it != codes.end()) bits += it->second;
        }
        return bits;
    }

    string decode(const string& bits) const {
        string result = "";
        string current = "";
        for (char b : bits) {
            current += b;
            auto it = reverseCodes.find(current);
            if (it != reverseCodes.end()) {
                result += it->second;
                current = "";
            }
        }
        return result;
    }

    const map<char, string>& getCodes() const { return codes; }

    void printCodes() const {
        cout << "\n--- Huffman Code Table ---\n";
        cout << string(45, '-') << "\n";
        cout << setw(8) << "Char" << " | " << setw(6) << "ASCII"
             << " | " << setw(5) << "Freq" << " | " << "Code\n";
        cout << string(45, '-') << "\n";

        // Sort by code length then alphabetically
        vector<pair<char, string>> sorted(codes.begin(), codes.end());
        sort(sorted.begin(), sorted.end(),
             [](auto& a, auto& b){ return a.second.length() < b.second.length(); });

        for (auto& p : sorted) {
            char c = p.first;
            string display = (c == '\n') ? "\\n" : (c == ' ') ? "SPC" : string(1, c);
            cout << setw(8) << display
                 << " | " << setw(6) << (int)c
                 << " |  ??? "
                 << " | " << p.second << "\n";
        }
    }

    void printTree() const {
        cout << "\n--- Huffman Tree ---\n";
        printTree(root, "", false);
    }
};

// ---------- Frequency Analyzer ----------
class FrequencyAnalyzer {
public:
    static map<char, int> analyze(const string& text) {
        map<char, int> freq;
        for (char c : text) freq[c]++;
        return freq;
    }

    static void printFrequency(const map<char, int>& freq) {
        cout << "\n--- Character Frequency Table ---\n";
        cout << string(40, '-') << "\n";

        vector<pair<int, char>> sorted;
        for (auto& p : freq) sorted.push_back({p.second, p.first});
        sort(sorted.rbegin(), sorted.rend());

        int total = 0;
        for (auto& p : sorted) total += p.first;

        for (auto& p : sorted) {
            char c = p.second;
            string display = (c == '\n') ? "\\n" : (c == ' ') ? "SPC" : string(1, c);
            double pct = (double)p.first / total * 100.0;
            int bar = (int)(pct / 2);
            cout << setw(5) << display
                 << " : " << setw(4) << p.first
                 << " (" << setw(5) << fixed << setprecision(1) << pct << "%) "
                 << string(bar, '=') << "\n";
        }
    }
};

// ---------- Compressor ----------
class Compressor {
private:
    HuffmanTree tree;

public:
    struct CompressionResult {
        string encodedBits;
        map<char, int> frequencies;
        int originalBits;
        int compressedBits;
        double ratio;
        double spaceSaving;
    };

    CompressionResult compress(const string& text) {
        CompressionResult result;
        result.frequencies = FrequencyAnalyzer::analyze(text);
        tree.build(result.frequencies);
        result.encodedBits = tree.encode(text);
        result.originalBits = text.size() * 8;
        result.compressedBits = result.encodedBits.size();
        result.ratio = (double)result.originalBits / result.compressedBits;
        result.spaceSaving = (1.0 - (double)result.compressedBits / result.originalBits) * 100.0;
        return result;
    }

    string decompress(const string& bits) {
        return tree.decode(bits);
    }

    const HuffmanTree& getTree() const { return tree; }

    void printStats(const string& original, const CompressionResult& r) {
        cout << "\n--- Compression Statistics ---\n";
        cout << string(45, '-') << "\n";
        cout << "  Original size   : " << setw(6) << r.originalBits   << " bits ("
             << original.size() << " bytes)\n";
        cout << "  Compressed size : " << setw(6) << r.compressedBits << " bits\n";
        cout << "  Compression ratio : " << fixed << setprecision(2) << r.ratio << ":1\n";
        cout << "  Space saved       : " << setprecision(1) << r.spaceSaving << "%\n";

        // Avg code length
        double avgLen = 0.0;
        int total = 0;
        for (auto& p : r.frequencies) total += p.second;
        for (auto& p : r.frequencies) {
            auto it = getTree().getCodes().find(p.first);
            if (it != getTree().getCodes().end())
                avgLen += (double)p.second / total * it->second.length();
        }
        cout << "  Avg code length   : " << setprecision(3) << avgLen << " bits/char\n";
        cout << "  Entropy bound     : >= " << setprecision(3) << avgLen * 0.97 << " bits/char\n";
    }
};

// ---------- Main ----------
int main() {
    cout << "========================================\n";
    cout << "    Huffman File Compression Simulator\n";
    cout << "========================================\n\n";

    // --- Example 1: Short string ---
    string text1 = "hello huffman compression algorithm";
    cout << "Input: \"" << text1 << "\"\n";

    Compressor comp1;
    auto result1 = comp1.compress(text1);

    FrequencyAnalyzer::printFrequency(result1.frequencies);
    comp1.getTree().printCodes();
    comp1.getTree().printTree();

    cout << "\n--- Encoded Bits (first 80) ---\n  ";
    cout << result1.encodedBits.substr(0, min(80, (int)result1.encodedBits.size())) << "...\n";

    comp1.printStats(text1, result1);

    string decoded1 = comp1.decompress(result1.encodedBits);
    cout << "\n  Decoded: \"" << decoded1 << "\"\n";
    cout << "  Lossless: " << (decoded1 == text1 ? "YES ✓" : "NO ✗") << "\n";

    // --- Example 2: Repetitive text (compresses better) ---
    cout << "\n========================================\n";
    string text2 = "aaaaaabbbbccddddddddeeeeeeeeeeeeee";
    cout << "Input: \"" << text2 << "\"\n";
    cout << "  (highly repetitive - should compress well)\n";

    Compressor comp2;
    auto result2 = comp2.compress(text2);
    comp2.getTree().printCodes();
    comp2.printStats(text2, result2);

    string decoded2 = comp2.decompress(result2.encodedBits);
    cout << "  Decoded: \"" << decoded2 << "\"\n";
    cout << "  Lossless: " << (decoded2 == text2 ? "YES ✓" : "NO ✗") << "\n";

    // --- Example 3: English paragraph ---
    cout << "\n========================================\n";
    string text3 = "The quick brown fox jumps over the lazy dog. "
                   "This sentence contains every letter of the alphabet. "
                   "Huffman coding is optimal for symbol-by-symbol encoding.";
    cout << "Input: [English paragraph, " << text3.size() << " chars]\n";

    Compressor comp3;
    auto result3 = comp3.compress(text3);
    comp3.getTree().printCodes();
    comp3.printStats(text3, result3);

    string decoded3 = comp3.decompress(result3.encodedBits);
    cout << "  Lossless: " << (decoded3 == text3 ? "YES ✓" : "NO ✗") << "\n";

    // --- Comparison Table ---
    cout << "\n--- Comparison Summary ---\n";
    cout << string(50, '-') << "\n";
    cout << setw(10) << "Text" << setw(12) << "Original" << setw(12) << "Compressed"
         << setw(10) << "Ratio" << setw(10) << "Saved\n";
    cout << string(50, '-') << "\n";
    cout << setw(10) << "Example 1" << setw(12) << result1.originalBits
         << setw(12) << result1.compressedBits
         << setw(9) << fixed << setprecision(2) << result1.ratio << "x"
         << setw(9) << setprecision(1) << result1.spaceSaving << "%\n";
    cout << setw(10) << "Example 2" << setw(12) << result2.originalBits
         << setw(12) << result2.compressedBits
         << setw(9) << result2.ratio << "x"
         << setw(9) << result2.spaceSaving << "%\n";
    cout << setw(10) << "Example 3" << setw(12) << result3.originalBits
         << setw(12) << result3.compressedBits
         << setw(9) << result3.ratio << "x"
         << setw(9) << result3.spaceSaving << "%\n";

    return 0;
}