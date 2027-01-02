#ifndef DETECTION_ENGINE_H
#define DETECTION_ENGINE_H

#include "./structures.h"
#include <iomanip>

constexpr std::size_t PORT_THRESHOLD = 10;
constexpr unsigned int SYN_THRESHOLD = 30;
constexpr unsigned int ICMP_THRESHOLD = 20;

constexpr auto TIME_WINDOW = std::chrono::seconds(10);

void detectARPChange(const std::string& senderIP, const std::string& senderMAC, DetectionState& detection){
    if(senderIP == "0.0.0.0"){
        return;
    }

    auto it = detection.arpTable.find(senderIP);
    
    // First Observation
    if(it == detection.arpTable.end()){
        detection.arpTable.emplace(senderIP, senderMAC);
        std::cout << "\n[New ARP Mapping]\n";
        std::cout << senderIP << " -> " << senderMAC << "\n";
        return;
    }

    // Existing IP with different MAC
    if(it->second != senderMAC){
        std::string conflictKey = senderIP + "|" + senderMAC;
        if(!detection.reportedConflicts.insert(conflictKey).second){
            return;
        }

        detection.arpAlerts++;

        std::cout << "\n================================\n";
        std::cout << "[Alert!] Possible ARP Spoofing\n";
        std::cout << "================================\n";
        std::cout << "IP Address: " << senderIP << "\n";
        std::cout << "Previous MAC: " << it->second << "\n";
        std::cout << "Observed MAC: " << senderMAC << "\n";
        std::cout << "================================\n";

    }
}

void printARPTable(const DetectionState& detection){
    std::cout <<"\nObserved ARP Table\n";
    std::cout << "-------------------------------------\n";
    
    std::cout << std::left << std::setw(20) << "IP Address" << "MAC Address\n";
    
    for(const auto& [ip, mac] : detection.arpTable){
        std::cout << std::setw(20) << ip << mac << "\n";
    }
    
    std::cout << "-------------------------------------\n";
    std::cout << "Total Mappings: " << detection.arpTable.size() << "\n";
    std::cout << std::right;
}

NetworkActivity& getActivity(const std::string& sourceIP, const std::string& destinationIP, DetectionState& detection){
    
    std::string key = sourceIP + " | " + destinationIP;
    NetworkActivity& activity = detection.activity[key];

    auto now = std::chrono::steady_clock::now();

    if(now - activity.windowStart >= TIME_WINDOW){
        activity.uniquePorts.clear();

        activity.synCount = 0;
        activity.icmpCount = 0;
        activity.windowStart = now;
    }
    return activity;
}

void detectPortActivity(const std::string& sourceIP, const std::string& destinationIP, uint16_t destinationPort, DetectionState& detection){
    NetworkActivity& activity = getActivity(sourceIP, destinationIP, detection);

    bool inserted = activity.uniquePorts.insert(destinationPort).second;

    if(inserted && activity.uniquePorts.size() == PORT_THRESHOLD){
        
        detection.portAlerts++;
        
        std::cout << "\n[Alert!] Suspicious Port Activity\n";
        std::cout << "Source IP: " << sourceIP << "\n";
        std::cout << "Destination IP: "<< destinationIP << "\n";
        std::cout << "Unique Ports: " << activity.uniquePorts.size() << "\n";
    }
}

void detectSYNActivity(const std::string& sourceIP, const std::string& destinationIP, DetectionState& detection){
    NetworkActivity& activity = getActivity(sourceIP, destinationIP, detection);

    activity.synCount++;
    
    if(activity.synCount == SYN_THRESHOLD){
        detection.synAlerts++;
        
        std::cout << "\n[Alert] Abnormal SYN Activity\n";
        std::cout << "Source IP: " << sourceIP << "\n";
        std::cout << "DestinationIP: "  << destinationIP << "\n";

        std::cout << "SYN Count: " << activity.synCount << "\n";
    }
}

#endif