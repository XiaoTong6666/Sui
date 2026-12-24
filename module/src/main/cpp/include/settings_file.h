#ifndef SUI_SETTINGS_FILE_H
#define SUI_SETTINGS_FILE_H

#include <string>
#include <vector>

struct SuiSettingsFile {
    bool adb_root_enabled = false;
    bool adb_root_zn = false;
    std::string adb_root_request;
    bool ksu_no_escape = false;
};

inline std::vector<std::string> SplitSettingsLines(const std::string& content) {
    std::vector<std::string> lines;
    size_t start = 0;
    while (start < content.size()) {
        const size_t end = content.find_first_of("\r\n", start);
        lines.push_back(content.substr(start, end - start));
        if (end == std::string::npos)
            break;
        start = end + 1;
        if (content[end] == '\r' && start < content.size() && content[start] == '\n')
            ++start;
    }
    return lines;
}

inline bool ValidSettingsRequest(const std::string& request) {
    if (request.size() != 36)
        return false;
    for (size_t i = 0; i < 36; ++i) {
        const char c = request[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-')
                return false;
        } else if ((c < '0' || c > '9') && (c < 'a' || c > 'f')) {
            return false;
        }
    }
    return true;
}

inline bool ParseSuiSettings(const std::string& content, SuiSettingsFile& settings) {
    const auto lines = SplitSettingsLines(content);
    if (lines.size() != 5 || lines[0] != "v1")
        return false;
    if (lines[1] != "adb_root_enabled=0" && lines[1] != "adb_root_enabled=1")
        return false;
    if (lines[2] != "adb_root_zn=0" && lines[2] != "adb_root_zn=1")
        return false;
    if (lines[3].rfind("adb_root_request=", 0) != 0)
        return false;
    if (lines[4] != "ksu_no_escape=0" && lines[4] != "ksu_no_escape=1")
        return false;
    const std::string request = lines[3].substr(std::string("adb_root_request=").size());
    if (!request.empty() && !ValidSettingsRequest(request))
        return false;
    settings.adb_root_enabled = lines[1] == "adb_root_enabled=1";
    settings.adb_root_zn = lines[2] == "adb_root_zn=1";
    settings.adb_root_request = request;
    settings.ksu_no_escape = lines[4] == "ksu_no_escape=1";
    return true;
}

#endif  // SUI_SETTINGS_FILE_H
