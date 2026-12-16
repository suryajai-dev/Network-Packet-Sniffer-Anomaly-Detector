CC       = gcc
CFLAGS   = -Wall -Wextra -O2 -I. -IC:/npcap-sdk/Include
LDFLAGS  = -LC:/npcap-sdk/Lib/x64 -lwpcap -lPacket -lws2_32
TARGET   = detector.exe
TEST_BIN = tests/test_tracker.exe
SRCS     = main.c tracker.c

all: $(TARGET)

$(TARGET): $(SRCS) headers.h tracker.h
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET) $(LDFLAGS)

test: tests/test_tracker.c tracker.c tracker.h headers.h
	$(CC) -Wall -Wextra -O2 -I. tests/test_tracker.c tracker.c -o $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -f $(TARGET) $(TEST_BIN)