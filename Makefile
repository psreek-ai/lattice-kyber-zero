CXX := g++
CXXFLAGS := -O3 -std=c++17 -Wall -Wextra -Werror

.PHONY: all verify chart clean

all: ml_kem_768 lll_attack

ml_kem_768: ml_kem_768.cpp
	$(CXX) $(CXXFLAGS) ml_kem_768.cpp -o ml_kem_768

lll_attack: lll_attack.cpp
	$(CXX) $(CXXFLAGS) lll_attack.cpp -o lll_attack

verify: all
	./ml_kem_768 --json ml_kem_results.json
	./lll_attack
	rm -f ml_kem_results.json

chart: verify
	python3 generate_chart.py

clean:
	rm -f ml_kem_768 lll_attack ml_kem_results.json
