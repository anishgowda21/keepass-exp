#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <istream>
#include <map>
#include <ostream>
#include <utility>
#include <vector>
using namespace std;

using Fields = map<uint8_t, vector<uint8_t>>;

enum color {
  RED,
  GREEN,
};

void PrintText(string text, color c) {
  switch (c) {
  case RED:
    cout << "\033[31m" << text << "\033[0m";
    return;
  case GREEN:
    cout << "\033[32m" << text << "\033[0m";
  }
}

bool ReadFields(istream &in, Fields &fields) {
  for (int i = 0; i < 64; i++) {
    uint8_t id;
    uint32_t len;

    if (!in.read(reinterpret_cast<char *>(&id), sizeof(id)))
      return false;

    if (!in.read(reinterpret_cast<char *>(&len), sizeof(len)))
      return false;

    if (len > (1u << 20))
      return false;

    vector<uint8_t> data(len);
    if (!in.read(reinterpret_cast<char *>(data.data()), len))
      return false;

    if (id == 0)
      return true;
    fields[id] = std::move(data);
  }
  return false;
}

bool CheckHeader(istream &in) {
  uint32_t sig1, sig2, version;
  if (!in.read(reinterpret_cast<char *>(&sig1), sizeof(sig1))) {
    return false;
  }

  if (!in.read(reinterpret_cast<char *>(&sig2), sizeof(sig2))) {
    return false;
  }

  cout << "Signature 1: ";
  if (sig1 != 0x9AA2D903) {
    PrintText("Invalid!!!\n", RED);
    return false;
  }
  PrintText("Valid...\n", GREEN);

  cout << "Signature 2: ";
  if (sig1 != 0x9AA2D903) {
    PrintText("Invalid!!!\n", RED);
    return false;
  }
  PrintText("Valid...\n", GREEN);

  if (!in.read(reinterpret_cast<char *>(&version), sizeof(version))) {
    return false;
  }

  uint16_t high = (version >> 16) & 0xFFFF;
  uint16_t low = version & 0xFFFF;

  cout << "Version: " << high << "." << low << endl;

  return true;
}

int main() {
  const string kdbx_file = "dummy.kdbx";

  ifstream in_file(kdbx_file, ios::binary);

  if (!in_file.is_open()) {
    cout << "Unable to open file" << endl;
    return 1;
  }

  cout << "Header Sigantures:\n";
  if (!CheckHeader(in_file)) {
    PrintText("Invalid Header\n", RED);
    exit(1);
  }

  Fields fields;
  if (!ReadFields(in_file, fields)) {
    PrintText("Invalid header fileds\n", RED);
    exit(1);
  }

  for (const auto &[key, val] : fields) {
    cout << static_cast<int>(key) << "(" << val.size() << " bytes): " << endl;
    for (uint8_t b : val) {
      cout << hex << setw(2) << setfill('0') << static_cast<int>(b);
    }
    cout << std::dec << endl;
  }

  return 0;
}