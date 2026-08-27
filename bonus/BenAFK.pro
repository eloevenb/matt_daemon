TEMPLATE = app
TARGET = BenAFK
DESTDIR = bin

CONFIG += c++17
CONFIG += warn_on

QT += widgets concurrent

# QTermWidget (Qt6) is installed system-wide but does not ship a usable pkg-config
# dependency for libutf8proc without the -dev package, so we link it manually.
INCLUDEPATH += /usr/include/qtermwidget6 inc
LIBS += -L/usr/lib/x86_64-linux-gnu -L/lib/x86_64-linux-gnu \
        -lqtermwidget6 -l:libutf8proc.so.3

HEADERS += \
    inc/MainWindow.hpp \
    inc/Client.hpp \
    inc/RSA.hpp \
    inc/BigInteger.hpp \
    inc/OAEP.hpp \
    inc/SHA256.hpp \
    inc/ChaCha20Poly1305.hpp \
    inc/Symmetric.hpp

SOURCES += \
    src/BenAFK.cpp \
    src/MainWindow.cpp \
    src/Client.cpp \
    src/RSA.cpp \
    src/BigInteger.cpp \
    src/OAEP.cpp \
    src/SHA256.cpp \
    src/ChaCha20Poly1305.cpp \
    src/Symmetric.cpp
