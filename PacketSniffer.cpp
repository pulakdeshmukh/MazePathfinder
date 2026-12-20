// ============================================================
// Project 4: Packet Sniffer Simulator
// OOP: Packet, Protocol, Logger, Analyzer classes
// DSA: Queue (capture buffer), Hash Map (IP tracking), Priority Queue
// Domain: Cybersecurity / Network Security
// ============================================================

#include <iostream>
#include <string>
#include <vector>
#include <queue>
#include <map>
#include <unordered_map>
#include <chrono>
#include <iomanip>
#include <algorithm>
#include <cstdlib>
#include <ctime>
using namespace std;

// ---------- Protocol Types ----------
enum class Protocol { TCP, UDP, ICMP, ARP, HTTP, HTTPS, DNS, UNKNOWN };

string protocolToString(Protocol p) {
    switch(p) {
        case Protocol::TCP:   return "TCP";
        case Protocol::UDP:   return "UDP";
        case Protocol::ICMP:  return "ICMP";
        case Protocol::ARP:   return "ARP";
        case Protocol::HTTP:  return "HTTP";
        case Protocol::HTTPS: return "HTTPS";
        case Protocol::DNS:   return "DNS";
        default:              return "UNKNOWN";
    }
}

// ---------- Packet ----------
struct Packet {
    int id;
    string srcIP;
    string dstIP;
    int srcPort;
    int dstPort;
    Protocol protocol;
    int size;           // bytes
    string payload;
    string timestamp;
    bool flagged;

    Packet(int id, string src, string dst, int sp, int dp,
           Protocol proto, int sz, string pl, string ts)
        : id(id), srcIP(src), dstIP(dst), srcPort(sp), dstPort(dp),
          protocol(proto), size(sz), payload(pl), timestamp(ts), flagged(false) {}

    void print() const {
        cout << "  [" << setw(4) << id << "] "
             << setw(15) << srcIP << ":" << setw(5) << srcPort
             << " -> "
             << setw(15) << dstIP << ":" << setw(5) << dstPort
             << "  " << setw(6) << protocolToString(protocol)
             << "  " << setw(5) << size << " B"
             << "  " << timestamp
             << (flagged ? "  [!FLAGGED]" : "")
             << "\n";
    }
};

// ---------- Capture Buffer (Queue) ----------
class CaptureBuffer {
private:
    queue<Packet> buffer;
    int maxSize;
    int totalCaptured;

public:
    CaptureBuffer(int max = 100) : maxSize(max), totalCaptured(0) {}

    void capture(const Packet& p) {
        if ((int)buffer.size() >= maxSize) buffer.pop(); // drop oldest
        buffer.push(p);
        totalCaptured++;
    }

    bool hasPackets() const { return !buffer.empty(); }
    int count() const { return buffer.size(); }
    int getTotalCaptured() const { return totalCaptured; }

    Packet next() {
        Packet p = buffer.front();
        buffer.pop();
        return p;
    }

    // Peek all (non-destructive)
    vector<Packet> peekAll() {
        vector<Packet> all;
        queue<Packet> temp = buffer;
        while (!temp.empty()) {
            all.push_back(temp.front());
            temp.pop();
        }
        return all;
    }
};

// ---------- IP Tracker (Hash Map) ----------
class IPTracker {
private:
    unordered_map<string, int> packetCount;
    unordered_map<string, int> byteCount;
    unordered_map<string, vector<int>> portActivity;

public:
    void record(const Packet& p) {
        packetCount[p.srcIP]++;
        byteCount[p.srcIP] += p.size;
        portActivity[p.srcIP].push_back(p.dstPort);
    }

    void printStats() const {
        cout << "\n--- IP Activity Summary ---\n";
        cout << string(60, '-') << "\n";
        cout << setw(16) << "IP Address" << " | " << setw(7) << "Packets"
             << " | " << setw(8) << "Bytes" << " | " << "Unique Dst Ports\n";
        cout << string(60, '-') << "\n";

        vector<pair<string,int>> sorted(packetCount.begin(), packetCount.end());
        sort(sorted.begin(), sorted.end(),
             [](auto& a, auto& b){ return a.second > b.second; });

        for (auto& p : sorted) {
            const string& ip = p.first;
            vector<int> ports = portActivity.at(ip);
            sort(ports.begin(), ports.end());
            ports.erase(unique(ports.begin(), ports.end()), ports.end());

            cout << setw(16) << ip << " | "
                 << setw(7) << p.second << " | "
                 << setw(8) << byteCount.at(ip) << " | ";
            for (int i = 0; i < min((int)ports.size(), 5); i++) {
                if (i) cout << ", ";
                cout << ports[i];
            }
            if ((int)ports.size() > 5) cout << "...(" << ports.size() << " total)";
            cout << "\n";
        }
    }

    int getPacketCount(const string& ip) const {
        auto it = packetCount.find(ip);
        return it != packetCount.end() ? it->second : 0;
    }
};

// ---------- Intrusion Detection Rules ----------
class IDSRule {
public:
    string name;
    string description;

    IDSRule(const string& n, const string& d) : name(n), description(d) {}
    virtual bool matches(const Packet& p, const IPTracker& tracker) const = 0;
    virtual ~IDSRule() {}
};

class PortScanRule : public IDSRule {
    int threshold;
public:
    PortScanRule(int t = 10) : IDSRule("PORT_SCAN", "Possible port scan detected"), threshold(t) {}
    bool matches(const Packet& p, const IPTracker& tracker) const override {
        return tracker.getPacketCount(p.srcIP) > threshold;
    }
};

class SuspiciousPortRule : public IDSRule {
    vector<int> suspiciousPorts = {22, 23, 3389, 4444, 5900, 6667, 8080};
public:
    SuspiciousPortRule() : IDSRule("SUSPICIOUS_PORT", "Traffic to known suspicious port") {}
    bool matches(const Packet& p, const IPTracker&) const override {
        return find(suspiciousPorts.begin(), suspiciousPorts.end(), p.dstPort) != suspiciousPorts.end();
    }
};

class LargePayloadRule : public IDSRule {
    int maxSize;
public:
    LargePayloadRule(int max = 1400) : IDSRule("LARGE_PAYLOAD", "Unusually large packet"), maxSize(max) {}
    bool matches(const Packet& p, const IPTracker&) const override {
        return p.size > maxSize;
    }
};

class ICMPFloodRule : public IDSRule {
public:
    ICMPFloodRule() : IDSRule("ICMP_FLOOD", "ICMP flood pattern") {}
    bool matches(const Packet& p, const IPTracker& tracker) const override {
        return p.protocol == Protocol::ICMP && tracker.getPacketCount(p.srcIP) > 5;
    }
};

// ---------- Alert (Priority Queue) ----------
struct Alert {
    int severity;   // 1=low, 2=med, 3=high
    string rule;
    string message;
    int packetId;

    bool operator<(const Alert& other) const {
        return severity < other.severity; // max-heap
    }
};

// ---------- Packet Analyzer ----------
class PacketAnalyzer {
private:
    vector<IDSRule*> rules;
    priority_queue<Alert> alertQueue;
    int totalAlerts = 0;

public:
    PacketAnalyzer() {
        rules.push_back(new PortScanRule(8));
        rules.push_back(new SuspiciousPortRule());
        rules.push_back(new LargePayloadRule(1200));
        rules.push_back(new ICMPFloodRule());
    }

    ~PacketAnalyzer() {
        for (auto r : rules) delete r;
    }

    void analyze(Packet& p, const IPTracker& tracker) {
        for (auto* rule : rules) {
            if (rule->matches(p, tracker)) {
                p.flagged = true;
                int sev = (rule->name == "PORT_SCAN" || rule->name == "ICMP_FLOOD") ? 3 : 2;
                alertQueue.push({sev, rule->name,
                    "Packet #" + to_string(p.id) + " from " + p.srcIP + ": " + rule->description,
                    p.id});
                totalAlerts++;
            }
        }
    }

    void printAlerts() {
        cout << "\n--- IDS Alerts (Highest Severity First) ---\n";
        cout << string(60, '-') << "\n";
        if (alertQueue.empty()) {
            cout << "  No alerts triggered.\n";
            return;
        }

        priority_queue<Alert> copy = alertQueue;
        while (!copy.empty()) {
            Alert a = copy.top(); copy.pop();
            string sevStr = (a.severity == 3) ? "[HIGH] " :
                            (a.severity == 2) ? "[MED]  " : "[LOW]  ";
            cout << "  " << sevStr << a.rule << " | " << a.message << "\n";
        }
        cout << "\n  Total Alerts: " << totalAlerts << "\n";
    }
};

// ---------- Traffic Generator (Simulation) ----------
class TrafficGenerator {
    int counter = 0;

    string randomIP(bool internal = false) {
        if (internal)
            return "192.168." + to_string(rand()%3) + "." + to_string(rand()%254+1);
        string ips[] = {"10.0.0.1","172.16.0.5","203.0.113.7","198.51.100.3","45.33.32.156","attacker.0.0.1"};
        return ips[rand() % 6];
    }

    string timestamp() {
        time_t t = time(nullptr);
        tm* now = localtime(&t);
        char buf[20];
        strftime(buf, sizeof(buf), "%H:%M:%S", now);
        return string(buf);
    }

public:
    Packet generate() {
        counter++;
        Protocol protos[] = {Protocol::TCP, Protocol::UDP, Protocol::ICMP,
                              Protocol::HTTP, Protocol::HTTPS, Protocol::DNS};
        int suspPorts[] = {22, 23, 3389, 4444, 80, 443, 53, 8080, 5900};

        Protocol proto = protos[rand() % 6];
        int dstPort = suspPorts[rand() % 9];
        int srcPort = 1024 + rand() % 60000;
        int size = 50 + rand() % 1500;
        string src = randomIP(rand() % 3 == 0);
        string dst = randomIP(true);

        return Packet(counter, src, dst, srcPort, dstPort, proto, size, "", timestamp());
    }
};

// ---------- Main ----------
int main() {
    srand((unsigned)time(nullptr));
    cout << "========================================\n";
    cout << "      Network Packet Sniffer / IDS\n";
    cout << "========================================\n\n";

    CaptureBuffer buffer(50);
    IPTracker tracker;
    PacketAnalyzer analyzer;
    TrafficGenerator gen;

    // Simulate traffic including attack patterns
    cout << "[*] Capturing network traffic...\n\n";
    cout << setw(6) << "ID" << "  "
         << setw(15) << "Source IP" << ":" << setw(5) << "Port"
         << " -> "
         << setw(15) << "Dest IP" << ":" << setw(5) << "Port"
         << "  Proto  Size   Time\n";
    cout << string(90, '-') << "\n";

    // Generate 20 normal + simulate attack burst
    for (int i = 0; i < 20; i++) {
        Packet p = gen.generate();
        buffer.capture(p);
        tracker.record(p);
        analyzer.analyze(p, tracker);
        p.print();
    }

    // Simulate port scan from one IP
    cout << "\n[!] Simulating port scan from 45.33.32.156...\n";
    for (int port : {21,22,23,25,80,443,3306,3389,5432,5900}) {
        Packet p(100 + port, "45.33.32.156", "192.168.1.1", 54321, port,
                 Protocol::TCP, 60, "", "attack");
        buffer.capture(p);
        tracker.record(p);
        analyzer.analyze(p, tracker);
        p.print();
    }

    // Print all analysis
    tracker.printStats();
    analyzer.printAlerts();

    cout << "\n--- Capture Summary ---\n";
    cout << "  Total packets captured: " << buffer.getTotalCaptured() << "\n";
    cout << "  Buffer currently holds: " << buffer.count() << " packets\n";

    return 0;
}