#ifndef DETECTION_ENGINE_H
#define DETECTION_ENGINE_H

#include "./structures.h"
#include "./function.h"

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

#endif