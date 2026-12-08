#include "ConfigReader.h"

#include <algorithm>
#include <charconv>
#include <cctype>
#include <fstream>
#include <iostream>
#include <sstream>

namespace {
std::string trim(std::string text) {
  const auto content = [](unsigned char ch) { return !std::isspace(ch); };
  text.erase(std::find_if(text.rbegin(), text.rend(), content).base(), text.end());
  text.erase(text.begin(), std::find_if(text.begin(), text.end(), content));
  return text;
}
}

bool ConfigReader::readConfig(bool show) {
  std::ifstream input(filename);
  std::size_t lineNumber = 0;
  auto fail = [&](const char *reason) {
    std::cerr << filename;
    if (lineNumber)
      std::cerr << ':' << lineNumber;
    std::cerr << ": " << reason << '\n';
    ok = false;
    return false;
  };
  if (!input)
    return fail("cannot open configuration");

  stringMap parsed;
  std::string section = "_global", tag, line;
  while (std::getline(input, line)) {
    ++lineNumber;
    line = trim(std::move(line));
    if (line.empty() || line.front() == '#')
      continue;

    if (line.front() == '<') {
      if (line.back() != '>')
        return fail("unterminated section");
      const auto declaration = trim(line.substr(1, line.size() - 2));
      if (!declaration.empty() && declaration.front() == '/') {
        if (tag.empty() || declaration.substr(1) != tag)
          return fail("unmatched closing section");
        tag.clear();
        section = "_global";
      } else {
        if (!tag.empty())
          return fail("nested sections are unsupported");
        std::istringstream fields(declaration);
        std::string extra;
        if (!(fields >> tag >> section) || fields >> extra || section == "_global")
          return fail("expected a section type and name");
      }
      continue;
    }

    const auto separator = line.find('=');
    if (separator == std::string::npos)
      return fail("expected key=value");
    const auto key = trim(line.substr(0, separator));
    if (key.empty())
      return fail("empty key");
    auto value = line.substr(separator + 1);
    for (size_t pos = 1; pos < value.size(); ++pos) {
      if (value[pos] == '#' && std::isspace(static_cast<unsigned char>(value[pos - 1]))) {
        value.resize(pos);
        break;
      }
    }
    value = trim(std::move(value));
    if (show)
      std::cout << section << ": '" << key << "'='" << value << "'\n";
    parsed[section][key] = value;
  }

  if (input.bad() || !input.eof())
    return fail("could not read configuration");
  if (!tag.empty())
    return fail("unclosed section");
  confMap = std::move(parsed);
  ok = true;
  return true;
}

ConfigReader::ConfigReader(std::string filename, bool show) : filename(std::move(filename)) {
  readConfig(show);
}

ConfigReader::~ConfigReader() = default;

string ConfigReader::getGlobalProperty(string propName, string defaultVal) {

  map<string, string>::iterator it;
  map<string, string> global = confMap["_global"];

  it = global.find(propName);

  if (it == global.end())
    return defaultVal;
  else
    return global[propName];
}

void ConfigReader::getNames(std::vector<string> &valuesVec) {

  valuesVec.clear();

  for (stringMap::iterator iter = confMap.begin(); iter != confMap.end();
       ++iter) {
    string k = iter->first;
    if (k != "_global")
      valuesVec.push_back(k);
  }
}

string ConfigReader::getProperty(string section, string propName) {

  stringMap::iterator i = confMap.find(section);
  if (i == confMap.end())
    return ""; // no section found

  map<string, string>::iterator it;
  map<string, string> sect = confMap[section];

  it = sect.find(propName);

  if (it == sect.end())
    return ""; // no property found

  return sect[propName];
}

int ConfigReader::getGlobalProperty(std::string name, int fallback) {
  const auto value = getGlobalProperty(std::move(name), std::string());
  auto first = value.data();
  auto last = first + value.size();
  if (first != last && *first == '+') {
    ++first;
    if (first == last || *first == '-')
      return fallback;
  }
  int number = 0;
  const auto result = std::from_chars(first, last, number);
  return result.ec == std::errc{} && result.ptr == last ? number : fallback;
}

void ConfigReader::getPropertiesForSection(std::string section,
                                           std::map<std::string, std::string> &properties) {
  getAllSectionProperties(std::move(section), properties);
}

void ConfigReader::getAllGlobalProperties(map<string, string> &res) {

  res.clear();

  map<string, string> global = confMap["_global"];

  for (map<string, string>::iterator iter = global.begin();
       iter != global.end(); ++iter) {
    string k = iter->first;
    string v = iter->second;
    res[k] = v;
  }
}

void ConfigReader::getAllSectionProperties(string section,
                                           map<string, string> &res) {

  res.clear();

  map<string, string> sect = confMap[section];

  for (map<string, string>::iterator iter = sect.begin(); iter != sect.end();
       ++iter) {
    string k = iter->first;
    string v = iter->second;
    res[k] = v;
  }
}

void ConfigReader::getAllPropertiesForSectionWithGlobal(
    string section, map<string, string> &res) {

  res.clear();
  // get global properties

  getAllGlobalProperties(res);

  // get self properties and mix it into res
  map<string, string> sect;

  getAllSectionProperties(section, sect);

  for (map<string, string>::iterator iter = sect.begin(); iter != sect.end();
       ++iter) {
    string k = iter->first;
    string v = iter->second;
    res[k] = v;
  }
}
