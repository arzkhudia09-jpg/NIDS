#include <iostream>
#include <pcap.h>

int main(){

    std::cout << "NIDS engine initiallizing....\n";
    std::cout << "Libcap Version:" << pcap_lib_version() << "\n\n";

    // Pointer to the first network interface
    pcap_if_t *alldevs = nullptr;                           // initiallizing a "alldevs" pointer with null address.

    // buffer for storing error message
    char errbuf[PCAP_ERRBUF_SIZE] = {};                     // allocating memory for error if occurs 

    // discover available network interfaces
    int result = pcap_findalldevs(&alldevs, errbuf);        // store address of network interface in 'alldevs' and error in 'errbuf'

    if (result == -1){
        std::cerr << "Interface Discovery Failed: " << errbuf << "\n";
        return 1;                                           
    }
    if (alldevs == nullptr){
        std::cout << "No Network Interface Found. \n";
        return 0;
    }

    std::cout << "Available Network Interfaces:\n" 
            << "-----------------------------\n";

    int count = 1;

    // traverse the linked list
    for (pcap_if_t *device = alldevs; device != nullptr; device = device->next){    // loop runs and store the name of devices in 'devices' untill device has become the nullptr.
        std::cout << count << ". " << device->name << "\n";
        count ++;
    }

    // Release all dynamically allocated memory 
    pcap_freealldevs(alldevs);                                // release the memory allocated to alldevs
    alldevs = nullptr;                                        // this prevent the particular pointer to retaining an address to freed memory

    return 0;
}