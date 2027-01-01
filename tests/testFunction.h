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

#endif