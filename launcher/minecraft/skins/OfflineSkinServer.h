// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <QByteArray>
#include <QHash>
#include <QString>
#include <QTcpServer>

/**
 * Minimal authlib-injector compatible server on 127.0.0.1.
 * It lets the game see the locally chosen skin of an offline account.
 */
class OfflineSkinServer : public QTcpServer {
    Q_OBJECT
   public:
    explicit OfflineSkinServer(QObject* parent = nullptr);

    //! Registers a player and returns the API root URL, or an empty string if the server cannot listen.
    QString serve(const QString& uuid, const QString& name, const QByteArray& png, bool slim);

    static QByteArray sign(const QByteArray& message);

   private:
    struct Player {
        QString name;
        QByteArray png;
        bool slim = false;
    };

    void onConnection();
    void respond(class QTcpSocket* socket, const QByteArray& method, const QString& path, const QByteArray& body);
    QString root() const;

    QHash<QString, Player> m_players;  // key: uuid without dashes
};
