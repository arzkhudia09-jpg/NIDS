#ifndef TESTFUNCTION_H
#define TESTFUNCTION_H

#include "../include/detection_engine.h"

void testARPDetection(){
    DetectionState detection{};

    std::cout << "\nTEST 1: New mapping\n";
    detectARPChange("192.168.1.1", "aa:aa:aa:aa:aa:aa", detection);

    std::cout << "\nTEST 2: Same mapping\n";
    detectARPChange("192.168.1.1", "aa:aa:aa:aa:aa:aa", detection);

    std::cout << "\nTEST 3: Conflicting mapping\n";
    detectARPChange("192.168.1.1", "dd:dd:dd:dd:dd:dd", detection);
    
    std::cout << "\nTEST 4: Duplicate conflict\n";
    detectARPChange("192.168.1.1", "dd:dd:dd:dd:dd:dd", detection);

    std::cout << "\nTEST 5: Different conflicting MAC\n";
    detectARPChange("192.168.1.1", "ee:ee:ee:ee:ee:ee", detection);

    std::cout << "\nTEST 6: Another legimate mapping\n";
    detectARPChange("192.168.1.20", "bb:bb:bb:bb:bb:bb", detection);

    std::cout << "\nTotal mappings: " << detection.arpTable.size() << "\n";
    std::cout << "Total alerts: " << detection.arpAlerts << "\n";
}

void testNetworkDetection(){
    DetectionState detection;
    std::string source = "192.168.1.10";
    std::string destination = "192.168.1.20";

    std::cout << "\nTEST 1: Repeated same port\n";

    for (int i = 0; i < 20; i++){
        detectPortActivity(source, destination, 80, detection);
    }

    std::cout << "Port Alerts: " << detection.portAlerts << "\n";

    std::cout << "\nTEST 2: Unique port\n";
    for (uint16_t port = 1000; port < 1010; port++){
        detectPortActivity(source, destination, port, detection);
    }

    std::cout << "Port Alerts: " << detection.portAlerts << "\n";

    std::cout << "\nTEST 3: SYN Activity\n";
    for (int i = 0; i < 40; i++){
        detectSYNActivity(source, destination, detection);
    }

    std::cout << "SYN Alerts: " << detection.synAlerts << "\n";

    std::cout << "\nTEST 4: ICMP Activity\n";
    for (int i = 0; i < 25; i++){
        detectICMPActivity(source, destination, detection);
    }

    std::cout << "ICMP Alerts: " << detection.icmpAlerts << "\n";

    std::cout << "\nTEST 5: Different source IP\n";
    detectSYNActivity("192.168.1.30", destination, detection);
    std::cout << "SYN Alerts: " << detection.synAlerts << "\n";
    
    std::cout << "\nTEST 6: Window Expiration\n";
    std::string key = source + "|" + destination;

    detection.activity[key].windowStart -= std::chrono::seconds(11);

    detectSYNActivity(source, destination, detection);

    std::cout << "Current SYN Count: " << detection.activity[key].synCount << "\n";
    std::cout << "Current Unique Ports: " << detection.activity[key].uniquePorts.size() << "\n";
    std::cout << "Current ICMP Count: " << detection.activity[key].icmpCount << "\n";

}

#endif