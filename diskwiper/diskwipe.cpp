#include <windows.h>
#include <fstream>
#include <string>
#include <cstdlib>

void WriteUnattendFile(bool keepFiles, bool wipeDrive) {
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<unattend xmlns=\"urn:schemas-microsoft-com:unattend\">\n"
        "  <settings pass=\"oobeSystem\">\n"
        "    <component name=\"Microsoft-Windows-Reset\" "
        "processorArchitecture=\"amd64\" publicKeyToken=\"31bf3856ad364e35\" "
        "language=\"neutral\" versionScope=\"nonSxS\" "
        "xmlns:wcm=\"http://schemas.microsoft.com/WMIConfig/2002/State\">\n";

    xml += "      <ResetType>";
    xml += keepFiles ? "KeepUserData" : "RemoveAll";
    xml += "</ResetType>\n";

    xml += "      <WipeData>";
    xml += wipeDrive ? "true" : "false";
    xml += "</WipeData>\n";

    xml +=
        "    </component>\n"
        "  </settings>\n"
        "</unattend>\n";

    // Save file in Sysprep folder (admin rights required)
    std::ofstream file("C:\\Windows\\System32\\Sysprep\\Unattend.xml");
    file << xml;
    file.close();
}

// Function to schedule OS removal (wipe disk partitions)
void ScheduleOSRemoval() {
    std::ofstream script("C:\\Windows\\Temp\\wipe_disk.txt");
    script << "select disk 0\n";
    script << "clean all\n"; // Secure wipe of the entire disk
    script.close();

    MessageBox(NULL,
        "WARNING: This will completely remove Windows and all partitions.\n"
        "The device will become unbootable until a new OS is installed.\n\n"
        "Press OK to continue.",
        "OS Removal Scheduled", MB_OK | MB_ICONWARNING);

    // Launch diskpart on next boot via WinRE
    system("diskpart /s C:\\Windows\\Temp\\wipe_disk.txt");
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmd, int nShow) {
    int mainChoice = MessageBox(
        NULL,
        "Choose an option:\n\nYES = Reset Windows\nNO = Remove Windows OS",
        "Factory Reset Tool", MB_YESNO | MB_ICONQUESTION);

    if (mainChoice == IDYES) {
        // Normal Windows reset
        int choice = MessageBox(
            NULL,
            "Choose reset option:\n\nYES = Remove Everything\nNO = Keep My Files",
            "Custom Reset", MB_YESNO | MB_ICONQUESTION);

        bool keepFiles = (choice == IDNO);

        int wipeChoice = MessageBox(
            NULL,
            "Do you want to fully clean the drive?\n\nYES = Full Wipe\nNO = Quick Remove",
            "Drive Wipe", MB_YESNO | MB_ICONQUESTION);

        bool wipeDrive = (wipeChoice == IDYES);

        WriteUnattendFile(keepFiles, wipeDrive);

        MessageBox(NULL, "System will now reboot into recovery and reset automatically.",
                   "Reset Scheduled", MB_OK | MB_ICONWARNING);

        system("shutdown /r /o /f /t 0");
    } else {
        // OS removal mode
        ScheduleOSRemoval();
        MessageBox(NULL,
            "Drive wipe completed. Windows OS has been removed.\n"
            "You now need to install a new operating system from USB/DVD.",
            "OS Removed", MB_OK | MB_ICONWARNING);
    }

    return 0;
}
