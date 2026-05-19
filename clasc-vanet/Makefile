CXX=g++
CXXFLAGS = -Iinclude\
            -Imiracl-core/cpp \
            -std=c++11
            
SRC = src/main.cpp \
      src/TA.cpp\
      src/crypto_utils.cpp \
      src/Vehicle.cpp

LIB = miracl-core/cpp/core.a

OUT = build/clasc

all:
	mkdir -p build
	$(CXX) $(SRC) $(LIB) \
	$(CXXFLAGS) \
	-o $(OUT)

run:
	./$(OUT)

clean:
	rm -f $(OUT)
