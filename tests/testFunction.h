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

    std::cout << "\nTotal mappings: " << detection.arpTable.size() << "\n";
    std::cout << "Total alerts: " << detection.arpAlerts << "\n";
}

#endif