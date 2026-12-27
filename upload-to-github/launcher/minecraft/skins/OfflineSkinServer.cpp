// SPDX-License-Identifier: GPL-3.0-only
#include "OfflineSkinServer.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTcpSocket>
#include <QUrl>
#include <array>

#include "OfflineSkinKey.h"

namespace {
constexpr int Words = 64;  // 2048 bit
using Big = std::array<quint32, Words>;

Big fromBytes(const QByteArray& bytes)
{
    Big out{};
    for (int i = 0; i < Words * 4; i++)
        out[i / 4] |= quint32(quint8(bytes[Words * 4 - 1 - i])) << (8 * (i % 4));
    return out;
}

// Montgomery multiplication: a * b * 2^-2048 mod n
Big montMul(const Big& a, const Big& b, const Big& n, quint32 n0inv)
{
    std::array<quint32, Words + 2> t{};
    for (int i = 0; i < Words; i++) {
        quint64 carry = 0;
        for (int j = 0; j < Words; j++) {
            quint64 v = quint64(t[j]) + quint64(a[j]) * b[i] + carry;
            t[j] = quint32(v);
            carry = v >> 32;
        }
        quint64 v = quint64(t[Words]) + carry;
        t[Words] = quint32(v);
        t[Words + 1] = quint32(v >> 32);

        const quint32 m = t[0] * n0inv;
        carry = (quint64(t[0]) + quint64(m) * n[0]) >> 32;
        for (int j = 1; j < Words; j++) {
            v = quint64(t[j]) + quint64(m) * n[j] + carry;
            t[j - 1] = quint32(v);
            carry = v >> 32;
        }
        v = quint64(t[Words]) + carry;
        t[Words - 1] = quint32(v);
        t[Words] = t[Words + 1] + quint32(v >> 32);
    }

    Big out{};
    quint64 borrow = 0;
    for (int i = 0; i < Words; i++) {
        quint64 v = quint64(t[i]) - n[i] - borrow;
        out[i] = quint32(v);
        borrow = (v >> 32) & 1;
    }
    if (t[Words] == 0 && borrow) {
        for (int i = 0; i < Words; i++)
            out[i] = t[i];
    }
    return out;
}
}  // namespace

// RSASSA-PKCS1-v1_5 with SHA-1, the format the game expects for texture signatures
QByteArray OfflineSkinServer::sign(const QByteArray& message)
{
    const QByteArray digest = QByteArray::fromHex("3021300906052b0e03021a05000414") +
                              QCryptographicHash::hash(message, QCryptographicHash::Sha1);
    const QByteArray block = QByteArray("\x00\x01", 2) + QByteArray(Words * 4 - 3 - digest.size(), char(0xff)) + QByteArray(1, '\0') + digest;

    const Big n = fromBytes(QByteArray::fromHex(OfflineSkinKey::Modulus));
    const Big d = fromBytes(QByteArray::fromHex(OfflineSkinKey::PrivateExponent));
    const Big r2 = fromBytes(QByteArray::fromHex(OfflineSkinKey::R2));

    quint32 inv = n[0];  // Newton iteration for n^-1 mod 2^32
    for (int i = 0; i < 5; i++)
        inv *= 2 - n[0] * inv;
    const quint32 n0inv = 0 - inv;

    Big one{};
    one[0] = 1;
    const Big base = montMul(fromBytes(block), r2, n, n0inv);
    Big result = montMul(one, r2, n, n0inv);
    for (int bit = Words * 32 - 1; bit >= 0; bit--) {
        result = montMul(result, result, n, n0inv);
        if ((d[bit / 32] >> (bit % 32)) & 1)
            result = montMul(result, base, n, n0inv);
    }
    result = montMul(result, one, n, n0inv);

    QByteArray out(Words * 4, '\0');
    for (int i = 0; i < Words * 4; i++)
        out[Words * 4 - 1 - i] = char(result[i / 4] >> (8 * (i % 4)));
    return out;
}

OfflineSkinServer::OfflineSkinServer(QObject* parent) : QTcpServer(parent)
{
    connect(this, &QTcpServer::newConnection, this, &OfflineSkinServer::onConnection);
}

QString OfflineSkinServer::root() const
{
    return QString("http://127.0.0.1:%1").arg(serverPort());
}

QString OfflineSkinServer::serve(const QString& uuid, const QString& name, const QByteArray& png, bool slim)
{
    if (!isListening() && !listen(QHostAddress::LocalHost))
        return {};
    m_players.insert(QString(uuid).remove('-').toLower(), { name, png, slim });
    return root();
}

void OfflineSkinServer::onConnection()
{
    while (auto* socket = nextPendingConnection()) {
        connect(socket, &QTcpSocket::disconnected, socket, &QObject::deleteLater);
        connect(socket, &QTcpSocket::readyRead, this, [this, socket] {
            QByteArray buffer = socket->property("buffer").toByteArray() + socket->readAll();
            if (buffer.size() > 65536) {
                socket->abort();
                return;
            }
            socket->setProperty("buffer", buffer);
            const auto end = buffer.indexOf("\r\n\r\n");
            if (end < 0)
                return;
            const auto lines = buffer.left(end).split('\n');
            qsizetype length = 0;
            for (const auto& line : lines) {
                if (line.toLower().startsWith("content-length:"))
                    length = line.mid(15).trimmed().toLongLong();
            }
            if (buffer.size() - end - 4 < length)
                return;
            const auto request = lines.first().split(' ');
            if (request.size() < 2) {
                socket->abort();
                return;
            }
            respond(socket, request[0], QUrl::fromEncoded(request[1]).path(), buffer.mid(end + 4));
        });
    }
}

void OfflineSkinServer::respond(QTcpSocket* socket, const QByteArray& method, const QString& path, const QByteArray& body)
{
    QByteArray status = "200 OK";
    QByteArray type = "application/json; charset=utf-8";
    QByteArray data;
    const auto json = [](const auto& value) { return QJsonDocument(value).toJson(QJsonDocument::Compact); };
    const auto hashOf = [](const QByteArray& png) { return QString::fromLatin1(QCryptographicHash::hash(png, QCryptographicHash::Sha256).toHex()); };

    const QString profilePrefix = "/sessionserver/session/minecraft/profile/";
    if (path == "/") {
        data = json(QJsonObject{ { "meta", QJsonObject{ { "serverName", "OffPrism local skins" },
                                                        { "implementationName", "offprism" },
                                                        { "implementationVersion", "1" } } },
                                 { "skinDomains", QJsonArray{ "127.0.0.1" } },
                                 { "signaturePublickey", OfflineSkinKey::PublicPem } });
    } else if (path.startsWith(profilePrefix) && m_players.contains(path.mid(profilePrefix.size()).toLower())) {
        const QString id = path.mid(profilePrefix.size()).toLower();
        const Player& player = m_players[id];
        QJsonObject skin{ { "url", root() + "/textures/" + hashOf(player.png) } };
        if (player.slim)
            skin["metadata"] = QJsonObject{ { "model", "slim" } };
        const QByteArray value = json(QJsonObject{ { "timestamp", QDateTime::currentMSecsSinceEpoch() },
                                                   { "profileId", id },
                                                   { "profileName", player.name },
                                                   { "textures", QJsonObject{ { "SKIN", skin } } } })
                                     .toBase64();
        const QJsonObject property{ { "name", "textures" },
                                    { "value", QString::fromLatin1(value) },
                                    { "signature", QString::fromLatin1(sign(value).toBase64()) } };
        data = json(QJsonObject{ { "id", id }, { "name", player.name }, { "properties", QJsonArray{ property } } });
    } else if (path.startsWith("/textures/")) {
        for (const auto& player : m_players) {
            if (hashOf(player.png) == path.mid(10)) {
                data = player.png;
                type = "image/png";
            }
        }
        if (data.isEmpty())
            status = "404 Not Found";
    } else if (method == "POST" && path == "/api/profiles/minecraft") {
        QJsonArray found;
        for (const auto& wanted : QJsonDocument::fromJson(body).array()) {
            for (auto it = m_players.cbegin(); it != m_players.cend(); ++it) {
                if (it->name.compare(wanted.toString(), Qt::CaseInsensitive) == 0)
                    found.append(QJsonObject{ { "id", it.key() }, { "name", it->name } });
            }
        }
        data = json(found);
    } else {
        // unknown players and every other service: "nothing here"
        status = "204 No Content";
    }

    socket->write("HTTP/1.1 " + status + "\r\nContent-Type: " + type + "\r\nContent-Length: " + QByteArray::number(data.size()) +
                  "\r\nConnection: close\r\n\r\n" + data);
    socket->disconnectFromHost();
}
