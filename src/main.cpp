#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <Windows.h>

typedef unsigned char BYTE;
struct Atom {
	Atom(bool w, BYTE b, WORD br, bool rip) : wildcard(w), byte(b), bytesToRead(br), rip(rip){}
	bool wildcard;
	BYTE byte;
	WORD bytesToRead;
	bool rip;
};

std::vector<BYTE> g_alignedFile{};
std::vector<Atom> g_signature{};
std::vector<uintptr_t> g_alignedFileOccurrences{};
uintptr_t g_targetData{};



void AlignVirtual() {
	IMAGE_DOS_HEADER* dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(g_alignedFile.data());
	IMAGE_NT_HEADERS* ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS*>(g_alignedFile.data() + dosHeader->e_lfanew);

	IMAGE_SECTION_HEADER* section = reinterpret_cast<IMAGE_SECTION_HEADER*>(
		reinterpret_cast<BYTE*>(&ntHeaders->OptionalHeader) +
		ntHeaders->FileHeader.SizeOfOptionalHeader);

	for (size_t i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i, ++section) {
		uintptr_t delta = section->VirtualAddress - section->PointerToRawData;

		g_alignedFile.insert(g_alignedFile.begin() + section->PointerToRawData, delta, 0x00);
		dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(g_alignedFile.data());
		ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS*>(g_alignedFile.data() + dosHeader->e_lfanew);
		section = reinterpret_cast<IMAGE_SECTION_HEADER*>(
			reinterpret_cast<BYTE*>(&ntHeaders->OptionalHeader) +
			ntHeaders->FileHeader.SizeOfOptionalHeader);
	}
}

void GetFile() {
input:
	std::string fileToAnalyze{};
	std::cout << "File: ";
	std::cin >> fileToAnalyze;
	std::cout << '\n';

	std::ifstream file(fileToAnalyze, std::ios::binary | std::ios::ate);
	if (!file.is_open()) {
		std::cout << "No such file as \"" << fileToAnalyze << "\"\n";
		goto input;
	}

	g_alignedFile.clear();
	g_alignedFile.resize(file.tellg());
	file.seekg(0);
	file.read(reinterpret_cast<char*>(g_alignedFile.data()), g_alignedFile.size());

	AlignVirtual();
}

BYTE CharToHalfByte(char ch) {
	if (ch >= '0' && ch <= '9') {
		return ch - '0';
	}
	else if (ch >= 'a' && ch <= 'f') {
		return ch - 'a' + 0xA;
	}
	else if (ch >= 'A' && ch <= 'F') {
		return ch - 'A' + 0xA;
	}
	return -1;
}

void GetSignature() {
input:
	std::string sigString{};
	g_signature.clear();

	std::cout << "Signature ($ - 4 byte read, ' - rip): ";
	if (std::cin.peek() == '\n')
		std::cin.ignore();
	std::getline(std::cin, sigString);

	std::cout << std::endl;

	bool rip = false;
	for (size_t i = 0; i < sigString.size(); ++i) {
		char ch = sigString[i];
		if (ch == ' ' || ch == '\n') continue;
		
		if (ch == '$') {
			g_signature.push_back(Atom(true, 0, 4, false));
			g_signature.push_back(Atom(true, 0, 0, false));
			g_signature.push_back(Atom(true, 0, 0, false));
			g_signature.push_back(Atom(true, 0, 0, false));
			continue;
		}
		if (ch == '?') {
			g_signature.push_back(Atom(true, 0, 0, false));
			continue;
		}
		if (ch == '\'') {
			rip = true;
			continue;
		}

		BYTE high = CharToHalfByte(ch);
		if (high != -1) {
			BYTE low = CharToHalfByte(sigString[i + 1]);
			if (low != -1) {
				g_signature.push_back(Atom(false, low + (high << 4), 0, rip));
				rip = false;
				++i;
				continue;
			}
			else {
				goto invalid;
			}
		}
		goto invalid;
	}
	return;

invalid:
	std::cout << "Invalid syntax\n";
	goto input;
}

void FindOccurrences() {
	size_t fileSize = g_alignedFile.size();
	size_t sigSize = g_signature.size();
	static bool found{};

	for (uintptr_t i = 0; i < fileSize - sigSize; ++i) {
		found = true;
		for (size_t atom = 0; atom < sigSize; ++atom) {
			if (g_signature[atom].wildcard) continue;
			if (g_signature[atom].byte == g_alignedFile[i + atom]) continue;
			found = false;
			break;
		}
		if (found) {
			g_alignedFileOccurrences.push_back(i);
		}
	}
}

void ExtractData() {
	uintptr_t relative{};
	uintptr_t rip{};
	for (size_t i = 0; i < g_signature.size(); ++i) {
		if (g_signature[i].wildcard && g_signature[i].bytesToRead) {
			size_t bytesToRead = g_signature[i].bytesToRead;
			for (int n = bytesToRead-1; n >=0 ; --n) {
				relative <<= 8;
				relative += g_alignedFile[g_alignedFileOccurrences[0] + i + n];
			}
			g_targetData = relative;
		}
		if (g_signature[i].rip) {
			rip = g_alignedFileOccurrences[0] + i;
		}
	}
	g_targetData += rip;
}

int main() {
	GetFile();
get_sig:
	GetSignature();
	FindOccurrences();

	if (g_alignedFileOccurrences.empty()) {
		std::cout << "no occurrences\n";
		goto get_sig;
	}
	if (g_alignedFileOccurrences.size() > 1) {
		std::cout << "signature not unique\n";
		goto get_sig;
	}

	std::cout << "--------------------------------\n";
	ExtractData();
	std::cout << "Offset found: 0x" << std::hex << g_targetData << std::endl;
	
	
	std::cin.get();
	return 0;
}