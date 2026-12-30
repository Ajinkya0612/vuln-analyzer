package com.example;

import javax.naming.InitialContext;
import javax.xml.parsers.DocumentBuilderFactory;
import java.sql.Connection;
import java.sql.Statement;

public class UserController {
    public void findUser(Connection conn, String username) throws Exception {
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM users WHERE username = '" + username + "'");
    }

    public Object lookupBean(String jndiName) throws Exception {
        InitialContext ctx = new InitialContext();
        return ctx.lookup(jndiName);
    }

    public void parseXml() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    }

    public void runShell(String arg) throws Exception {
        Runtime.getRuntime().exec("sh -c echo " + arg);
    }

    public void suppressedExample(Connection conn, String id) throws Exception {
        Statement stmt = conn.createStatement();
        // vuln-analyzer-ignore: JAVA-SQLI-001
        stmt.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
    }
}
