#pragma once

#include <QFutureWatcher>
#include <QMainWindow>
#include <atomic>
#include <thread>

#include "Client.hpp"
#include "RSA.hpp"

QT_BEGIN_NAMESPACE
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
class QTermWidget;
QT_END_NAMESPACE

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(Client *client, const RSA::KeyPair &keys, const std::string &key_dir, QWidget *parent = nullptr);
    ~MainWindow() override;

private slots:
    void onTerminalInput(const char *data, int size);
    void onServerMessage(const QString &message);
    void onKeygenFinished();
    void generateKeys();
    void copyPublicKey();
    void copyPrivateKey();
    void toggleConnection();
    void onConnectionLost();
    void toggleShell();

private:
    void setupTerminal(QWidget *tab);
    void setupKeysTab(QWidget *tab);
    void startReceiveThread();
    void stopReceiveThread();
    void receiveLoop();
    void displayKeys(const RSA::KeyPair &keys);
    void sendPrompt();
    void writeToTerminal(const QString &text);
    void setConnected(bool connected);

    Client *client_;
    QTabWidget *tabs_;
    QTermWidget *terminal_;

    QPushButton *keygenButton_;
    QLabel *keygenStatus_;
    QPlainTextEdit *publicKeyEdit_;
    QPlainTextEdit *privateKeyEdit_;

    QPushButton *reconnectButton_;
    QPushButton *shellButton_;

    QFutureWatcher<RSA::KeyPair> keygenWatcher_;
    RSA::KeyPair keys_;
    std::string key_dir_;

    QString inputBuffer_;
    bool connected_;
    std::atomic<bool> shell_mode_;
    std::atomic<bool> stopReceive_;
    std::thread receiveThread_;
};
