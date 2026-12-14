build/keepass-exp: src/main.cpp
	mkdir -p build
	$(CXX) -std=c++17 $< -o $@