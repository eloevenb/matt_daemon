#include "../inc/MainWindow.hpp"

#include <QAction>
#include <QApplication>
#include <QByteArray>
#include <QClipboard>
#include <QFont>
#include <QHBoxLayout>
#include <QKeySequence>
#include <QLabel>
#include <QMenu>
#include <QMenuBar>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QStatusBar>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QtConcurrent/QtConcurrentRun>

#include <qtermwidget.h>
#include <qtermwidget_interface.h>

#include <cerrno>
#include <unistd.h>

MainWindow::MainWindow(Client *client, const RSA::KeyPair &keys, const std::string &key_dir, QWidget *parent)
    : QMainWindow(parent)
    , client_(client)
    , terminal_(nullptr)
    , keygenButton_(nullptr)
    , keygenStatus_(nullptr)
    , publicKeyEdit_(nullptr)
    , privateKeyEdit_(nullptr)
    , reconnectButton_(nullptr)
    , shellButton_(nullptr)
    , keys_(keys)
    , key_dir_(key_dir)
    , connected_(false)
    , shell_mode_(false)
    , stopReceive_(false) {

    setWindowTitle("BenAFK");
    resize(960, 600);

    QMenu *fileMenu = menuBar()->addMenu("File");
    QAction *quitAction = new QAction("Quit", this);
    quitAction->setShortcut(QKeySequence::Quit);
    connect(quitAction, &QAction::triggered, this, &QWidget::close);
    fileMenu->addAction(quitAction);

    tabs_ = new QTabWidget(this);
    setCentralWidget(tabs_);

    QWidget *terminalTab = new QWidget(this);
    setupTerminal(terminalTab);
    tabs_->addTab(terminalTab, "Terminal");

    QWidget *keysTab = new QWidget(this);
    setupKeysTab(keysTab);
    tabs_->addTab(keysTab, "Keys");

    connect(tabs_, &QTabWidget::currentChanged, this, [this, keysTab](int index) {
        if (tabs_->widget(index) == keysTab)
            displayKeys(keys_);
    });

    displayKeys(keys_);

    QTimer::singleShot(0, this, [this]() { displayKeys(keys_); });

    connect(&keygenWatcher_, &QFutureWatcher<RSA::KeyPair>::finished,
            this, &MainWindow::onKeygenFinished);

    setConnected(true);

    startReceiveThread();

    writeToTerminal(QString("Connected to %1:%2\nAuthenticated.\n")
                            .arg(QString::fromStdString(client_->ip()))
                            .arg(client_->port()));
    sendPrompt();
}

MainWindow::~MainWindow() {
    stopReceiveThread();
    if (client_)
        client_->disconnect();
}

void MainWindow::setupTerminal(QWidget *tab) {
    QVBoxLayout *layout = new QVBoxLayout(tab);
    layout->setContentsMargins(0, 0, 0, 0);

    QHBoxLayout *topLayout = new QHBoxLayout();
    reconnectButton_ = new QPushButton("Disconnect", tab);
    connect(reconnectButton_, &QPushButton::clicked, this, &MainWindow::toggleConnection);
    topLayout->addWidget(reconnectButton_);

    shellButton_ = new QPushButton("Shell", tab);
    connect(shellButton_, &QPushButton::clicked, this, &MainWindow::toggleShell);
    topLayout->addWidget(shellButton_);

    topLayout->addStretch();
    layout->addLayout(topLayout);

    terminal_ = new QTermWidget(0, tab);
    terminal_->setTerminalFont(QFont("Monospace", 10));
    terminal_->setScrollBarPosition(QTermWidgetInterface::ScrollBarRight);
    terminal_->setHistorySize(10000);
    terminal_->setColorScheme("Linux");
    terminal_->setTerminalSizeHint(true);
    terminal_->startTerminalTeletype();

    connect(terminal_, &QTermWidget::sendData,
            this, &MainWindow::onTerminalInput);

    QAction *copyAction = new QAction("Copy", terminal_);
    copyAction->setShortcut(QKeySequence("Ctrl+Shift+C"));
    copyAction->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    terminal_->addAction(copyAction);
    connect(copyAction, &QAction::triggered, this, [this]() {
        QString text = terminal_->selectedText();
        if (!text.isEmpty())
            QApplication::clipboard()->setText(text);
    });

    QAction *pasteAction = new QAction("Paste", terminal_);
    pasteAction->setShortcut(QKeySequence("Ctrl+Shift+V"));
    pasteAction->setShortcutContext(Qt::WidgetWithChildrenShortcut);
    terminal_->addAction(pasteAction);
    connect(pasteAction, &QAction::triggered, terminal_, &QTermWidget::pasteClipboard);

    connect(terminal_, &QTermWidget::copyAvailable,
            copyAction, &QAction::setEnabled);
    copyAction->setEnabled(true);

    layout->addWidget(terminal_);
}

void MainWindow::setupKeysTab(QWidget *tab) {
    QVBoxLayout *layout = new QVBoxLayout(tab);

    keygenButton_ = new QPushButton("Generate 2048-bit RSA key pair", tab);
    keygenStatus_ = new QLabel("Loaded keys from ~/.benafk", tab);

    publicKeyEdit_ = new QPlainTextEdit(tab);
    publicKeyEdit_->setReadOnly(true);
    publicKeyEdit_->setPlaceholderText("Public key will appear here");

    privateKeyEdit_ = new QPlainTextEdit(tab);
    privateKeyEdit_->setReadOnly(true);
    privateKeyEdit_->setPlaceholderText("Private key will appear here");

    QPushButton *copyPublicButton = new QPushButton("Copy public key", tab);
    QPushButton *copyPrivateButton = new QPushButton("Copy private key", tab);

    connect(keygenButton_, &QPushButton::clicked, this, &MainWindow::generateKeys);
    connect(copyPublicButton, &QPushButton::clicked, this, &MainWindow::copyPublicKey);
    connect(copyPrivateButton, &QPushButton::clicked, this, &MainWindow::copyPrivateKey);

    layout->addWidget(keygenButton_);
    layout->addWidget(keygenStatus_);
    layout->addWidget(new QLabel("Public key:", tab));
    layout->addWidget(publicKeyEdit_);
    layout->addWidget(copyPublicButton);
    layout->addWidget(new QLabel("Private key:", tab));
    layout->addWidget(privateKeyEdit_);
    layout->addWidget(copyPrivateButton);
    layout->addStretch();
}

void MainWindow::startReceiveThread() {
    stopReceive_ = false;
    receiveThread_ = std::thread(&MainWindow::receiveLoop, this);
}

void MainWindow::stopReceiveThread() {
    stopReceive_ = true;
    if (client_)
        client_->shutdown();
    if (receiveThread_.joinable())
        receiveThread_.join();
}

void MainWindow::receiveLoop() {
    try {
        while (!stopReceive_.load()) {
            std::string msg = shell_mode_.load() ? client_->receive_shell_data() : client_->receive_message();
            if (msg == "SHELL_OK")
                shell_mode_ = true;
            else if (msg == "SHELL_EXIT")
                shell_mode_ = false;
            QString text = QString::fromStdString(msg);
            QMetaObject::invokeMethod(this, [this, text]() { onServerMessage(text); },
                                      Qt::QueuedConnection);
        }
    } catch (const std::exception &) {
        if (!stopReceive_.load()) {
            if (client_)
                client_->disconnect();
            QMetaObject::invokeMethod(this, [this]() {
                onConnectionLost();
            }, Qt::QueuedConnection);
        }
    }
}

void MainWindow::onTerminalInput(const char *data, int size) {
    if (shell_mode_) {
        if (!connected_)
            return;
        try {
            client_->send_shell_data(std::string(data, static_cast<size_t>(size)));
        } catch (const std::exception &e) {
            writeToTerminal(QString("\nShell send error: %1\n").arg(e.what()));
        }
        return;
    }

    for (int i = 0; i < size; ++i) {
        unsigned char c = static_cast<unsigned char>(data[i]);

        if (c == '\r' || c == '\n') {
            writeToTerminal("\n");
            if (!connected_) {
                inputBuffer_.clear();
                writeToTerminal("Not connected. Click Connect to send commands.\n> ");
                return;
            }
            QString line = inputBuffer_;
            inputBuffer_.clear();
            try {
                client_->send_message(line.toStdString());
            } catch (const std::exception &e) {
                writeToTerminal(QString("Send error: %1\n> ").arg(e.what()));
            }
            return;
        }

        if (c == '\b' || c == 0x7F) {
            if (!inputBuffer_.isEmpty()) {
                inputBuffer_.chop(1);
                writeToTerminal("\b \b");
            }
            continue;
        }

        if (c == 0x03) {
            inputBuffer_.clear();
            writeToTerminal("^C\n> ");
            continue;
        }

        if (c == 0x15) {
            int len = inputBuffer_.size();
            inputBuffer_.clear();
            for (int k = 0; k < len; ++k)
                writeToTerminal("\b \b");
            continue;
        }

        if (c >= 0x20 && c < 0x7F) {
            inputBuffer_.append(QChar(c));
            writeToTerminal(QString(QChar(c)));
        }
    }
}

void MainWindow::onServerMessage(const QString &message) {
    if (message == "SHELL_OK") {
        shell_mode_ = true;
        writeToTerminal("\nShell mode active. Type 'exit' to return.\n");
        if (shellButton_)
            shellButton_->setEnabled(false);
        return;
    }

    if (message == "SHELL_EXIT") {
        shell_mode_ = false;
        writeToTerminal("\nShell session ended.\n> ");
        if (shellButton_)
            shellButton_->setEnabled(true);
        return;
    }

    if (shell_mode_.load()) {
        writeToTerminal(message);
        return;
    }

    if (message.startsWith("SHELL_FAIL")) {
        writeToTerminal("\n" + message + "\n> ");
        return;
    }

    writeToTerminal(message + "\n> ");
}

void MainWindow::sendPrompt() {
    writeToTerminal("> ");
}

void MainWindow::writeToTerminal(const QString &text) {
    int fd = terminal_->getPtySlaveFd();
    if (fd < 0)
        return;
    QByteArray bytes = text.toUtf8();
    ssize_t written = 0;
    while (written < bytes.size()) {
        ssize_t n = ::write(fd, bytes.constData() + written, bytes.size() - written);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        written += n;
    }
}

void MainWindow::setConnected(bool connected) {
    connected_ = connected;
    if (reconnectButton_) {
        reconnectButton_->setText(connected ? "Disconnect" : "Connect");
        reconnectButton_->setEnabled(true);
    }
    if (shellButton_) {
        shellButton_->setEnabled(connected && !shell_mode_);
    }
    if (!connected)
        shell_mode_ = false;
    if (connected) {
        statusBar()->showMessage(QString("Connected to %1:%2 | Authenticated: %3")
                                     .arg(QString::fromStdString(client_->ip()))
                                     .arg(client_->port())
                                     .arg(client_->is_authenticated() ? "yes" : "no"));
    } else {
        statusBar()->showMessage("Disconnected");
    }
}

void MainWindow::onConnectionLost() {
    if (!connected_)
        return;
    setConnected(false);
    writeToTerminal("\nConnection closed by server. Click Connect to reconnect.\n");
}

void MainWindow::toggleConnection() {
    if (!client_)
        return;
    if (connected_) {
        stopReceiveThread();
        client_->disconnect();
        setConnected(false);
        writeToTerminal("\nDisconnected from server.\n");
    } else {
        reconnectButton_->setEnabled(false);
        writeToTerminal("\nConnecting to server...\n");
        try {
            client_->connect();
            client_->authenticate();
        } catch (const std::exception &e) {
            writeToTerminal(QString("Connection failed: %1\n").arg(e.what()));
            reconnectButton_->setEnabled(true);
            return;
        }
        if (receiveThread_.joinable())
            receiveThread_.join();
        setConnected(true);
        writeToTerminal(QString("Connected to %1:%2\nAuthenticated.\n")
                                .arg(QString::fromStdString(client_->ip()))
                                .arg(client_->port()));
        startReceiveThread();
        sendPrompt();
    }
}

void MainWindow::toggleShell() {
    if (!client_ || !connected_)
        return;
    if (shell_mode_) {
        writeToTerminal("\nUse 'exit' in the shell to return to command mode.\n");
        return;
    }
    try {
        client_->send_message("shell");
    } catch (const std::exception &e) {
        writeToTerminal(QString("Shell request failed: %1\n").arg(e.what()));
    }
}

void MainWindow::generateKeys() {
    if (keygenWatcher_.isRunning())
        return;

    keygenButton_->setEnabled(false);
    keygenStatus_->setText("Generating key pair...");
    publicKeyEdit_->clear();
    privateKeyEdit_->clear();

    QFuture<RSA::KeyPair> future = QtConcurrent::run([]() {
        RSA rsa(2048, 65537);
        return rsa.generate_key_pair();
    });

    keygenWatcher_.setFuture(future);
}

void MainWindow::onKeygenFinished() {
    keygenButton_->setEnabled(true);

    try {
        keys_ = keygenWatcher_.result();
        RSA::save_key_pair(key_dir_ + "/privatekey.rsa", key_dir_ + "/publickey.rsa", keys_);
        displayKeys(keys_);
        keygenStatus_->setText("Key pair generated and saved to ~/.benafk");
    } catch (const std::exception &e) {
        keygenStatus_->setText(QString("Key generation failed: %1").arg(e.what()));
    }
}

void MainWindow::displayKeys(const RSA::KeyPair &keys) {
    QString publicText = QString("n = %1\ne = %2")
                             .arg(QString::fromStdString(keys.public_key.n.to_hex()))
                             .arg(keys.public_key.e);
    QString privateText = QString("n = %1\nd = %2")
                              .arg(QString::fromStdString(keys.private_key.n.to_hex()))
                              .arg(QString::fromStdString(keys.private_key.d.to_hex()));
    publicKeyEdit_->setPlainText(publicText);
    privateKeyEdit_->setPlainText(privateText);
}

void MainWindow::copyPublicKey() {
    QApplication::clipboard()->setText(publicKeyEdit_->toPlainText());
}

void MainWindow::copyPrivateKey() {
    QApplication::clipboard()->setText(privateKeyEdit_->toPlainText());
}
