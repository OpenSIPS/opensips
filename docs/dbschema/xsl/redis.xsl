<?xml version='1.0'?>
<!--
 * XSL converter script for db_redis provisioning files
 *
 * This file is part of opensips, a free SIP server.
 *
 * opensips is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version
 *
 * opensips is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301  USA
-->

<!-- One <prefix>create.redis file of redis-cli commands per schema group;
     the format is described in scripts/redis/README -->

<xsl:stylesheet xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
                version='1.0'
                xmlns:xi="http://www.w3.org/2001/XInclude">

    <xsl:import href="common.xsl"/>
    <xsl:output method="text" indent="no" omit-xml-declaration="yes"/>

    <xsl:template match="/">
	<xsl:variable name="createfile" select="concat($dir, '/', $prefix, 'create.redis')"/>
	<xsl:document href="{$createfile}" method="text" indent="no" omit-xml-declaration="yes">
	    <xsl:text>HSET schema:version __format 2 __cols "table_name table_version" __pk table_name table_name string table_version int,unsigned __default:table_version "0"&#x0A;</xsl:text>
	    <xsl:apply-templates select="/database[1]"/>
	</xsl:document>
    </xsl:template>

    <xsl:template match="table[normalize-space(name)='version']"/>

    <!-- indexes that only db_redis needs, as " table:column " words -->
    <xsl:variable name="redis.index" select="' location:username '"/>
    <!-- insert-only log tables: an index would only make each insert dearer -->
    <xsl:variable name="redis.noindex" select="' acc missed_calls sip_trace '"/>

    <!-- range indexes (sorted by value), as " table:column " words -->
    <xsl:variable name="redis.rindex" select="' location:expires '"/>

    <!-- usable only on a new table: rows written earlier have no entries -->
    <xsl:variable name="redis.idxok">if redis.call('EXISTS',KEYS[1])==0 then redis.call('HSET',KEYS[1],unpack(ARGV)) end return 1</xsl:variable>

    <!-- a name is one redis-cli argument and one word of __cols -->
    <xsl:template name="redis-name">
	<xsl:param name="select" select="."/>
	<xsl:variable name="name">
	    <xsl:call-template name="get-name">
		<xsl:with-param name="select" select="$select"/>
	    </xsl:call-template>
	</xsl:variable>
	<xsl:if test="$name='' or translate($name,
		'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_', '')!=''
		or ($select/self::table and string-length($name) &gt; 64)">
	    <xsl:message terminate="yes">
		<xsl:text>ERROR: db_redis cannot use the </xsl:text>
		<xsl:value-of select="local-name($select)"/>
		<xsl:text> name '</xsl:text>
		<xsl:value-of select="$name"/>
		<xsl:text>': [A-Za-z0-9_] only, not empty, tables up to 64 bytes.</xsl:text>
	    </xsl:message>
	</xsl:if>
	<xsl:value-of select="$name"/>
    </xsl:template>

    <xsl:template match="table">
	<xsl:variable name="table.name">
	    <xsl:call-template name="redis-name"/>
	</xsl:variable>

	<xsl:if test="count(column[primary])!=1">
	    <xsl:message terminate="yes">
		<xsl:text>ERROR: Table: </xsl:text>
		<xsl:value-of select="$table.name"/>
		<xsl:text> - db_redis needs exactly one primary key column.</xsl:text>
	    </xsl:message>
	</xsl:if>

	<xsl:variable name="index">
	    <xsl:apply-templates select="column" mode="index">
		<xsl:with-param name="table.name" select="$table.name"/>
	    </xsl:apply-templates>
	</xsl:variable>

	<xsl:variable name="rindex">
	    <xsl:apply-templates select="column" mode="rindex">
		<xsl:with-param name="table.name" select="$table.name"/>
	    </xsl:apply-templates>
	</xsl:variable>

	<xsl:if test="$index!='' or $rindex!=''">
	    <xsl:text>EVAL "</xsl:text>
	    <xsl:value-of select="$redis.idxok"/>
	    <xsl:text>" 1 schema:</xsl:text>
	    <xsl:value-of select="$table.name"/>
	    <xsl:if test="$index!=''">
		<xsl:text> __idxok "</xsl:text>
		<xsl:value-of select="normalize-space($index)"/>
		<xsl:text>"</xsl:text>
	    </xsl:if>
	    <xsl:if test="$rindex!=''">
		<xsl:text> __ridxok "</xsl:text>
		<xsl:value-of select="normalize-space($rindex)"/>
		<xsl:text>"</xsl:text>
	    </xsl:if>
	    <xsl:text>&#x0A;</xsl:text>
	</xsl:if>

	<xsl:text>HSET schema:</xsl:text>
	<xsl:value-of select="$table.name"/>
	<xsl:text> __format 2 __cols "</xsl:text>
	<xsl:for-each select="column">
	    <xsl:call-template name="redis-name"/>
	    <xsl:if test="position()!=last()">
		<xsl:text> </xsl:text>
	    </xsl:if>
	</xsl:for-each>
	<xsl:text>" __pk </xsl:text>
	<xsl:for-each select="column[primary]">
	    <xsl:call-template name="redis-name"/>
	</xsl:for-each>
	<xsl:apply-templates select="column"/>
	<xsl:apply-templates select="column" mode="default"/>
	<xsl:if test="$index!=''">
	    <xsl:text> __index "</xsl:text>
	    <xsl:value-of select="normalize-space($index)"/>
	    <xsl:text>"</xsl:text>
	</xsl:if>
	<xsl:if test="$rindex!=''">
	    <xsl:text> __rindex "</xsl:text>
	    <xsl:value-of select="normalize-space($rindex)"/>
	    <xsl:text>"</xsl:text>
	</xsl:if>
	<xsl:text>&#x0A;</xsl:text>

	<xsl:apply-templates select="version"/>
    </xsl:template>

    <xsl:template match="version">
	<xsl:variable name="table.name">
	    <xsl:call-template name="redis-name">
		<xsl:with-param name="select" select="parent::table"/>
	    </xsl:call-template>
	</xsl:variable>
	<xsl:variable name="version" select="normalize-space(text())"/>
	<xsl:if test="$version='' or translate($version, '0123456789', '')!=''">
	    <xsl:message terminate="yes">
		<xsl:text>ERROR: Table: </xsl:text>
		<xsl:value-of select="$table.name"/>
		<xsl:text> - the version must be a number.</xsl:text>
	    </xsl:message>
	</xsl:if>
	<xsl:text>HSET version:</xsl:text>
	<xsl:value-of select="$table.name"/>
	<xsl:text> table_name </xsl:text>
	<xsl:value-of select="$table.name"/>
	<xsl:text> table_version </xsl:text>
	<xsl:value-of select="$version"/>
	<xsl:text>&#x0A;</xsl:text>
    </xsl:template>

    <xsl:template match="column">
	<xsl:variable name="type">
	    <xsl:call-template name="get-type"/>
	</xsl:variable>
	<xsl:variable name="sign">
	    <xsl:call-template name="get-sign"/>
	</xsl:variable>

	<xsl:if test="autoincrement and not(primary)">
	    <xsl:message terminate="yes">
		<xsl:text>ERROR: Table: </xsl:text>
		<xsl:value-of select="normalize-space(parent::table/name)"/>
		<xsl:text>, column: </xsl:text>
		<xsl:value-of select="normalize-space(name)"/>
		<xsl:text> - db_redis auto-increments the primary key only.</xsl:text>
	    </xsl:message>
	</xsl:if>

	<xsl:text> </xsl:text>
	<xsl:call-template name="redis-name"/>
	<xsl:text> </xsl:text>
	<xsl:choose>
	    <xsl:when test="$type='char' or $type='short' or $type='int'">
		<xsl:text>int</xsl:text>
	    </xsl:when>
	    <xsl:when test="$type='long' or $type='bigint'">
		<xsl:text>bigint</xsl:text>
	    </xsl:when>
	    <xsl:when test="$type='datetime'">
		<xsl:text>datetime</xsl:text>
	    </xsl:when>
	    <xsl:when test="$type='float' or $type='double'">
		<xsl:text>double</xsl:text>
	    </xsl:when>
	    <xsl:when test="$type='string' or $type='text'">
		<xsl:text>string</xsl:text>
	    </xsl:when>
	    <xsl:when test="$type='binary' or $type='blob'">
		<xsl:text>blob</xsl:text>
	    </xsl:when>
	    <xsl:otherwise>
		<xsl:message terminate="yes">
		    <xsl:text>ERROR: Table: </xsl:text>
		    <xsl:value-of select="normalize-space(parent::table/name)"/>
		    <xsl:text>, column: </xsl:text>
		    <xsl:value-of select="normalize-space(name)"/>
		    <xsl:text> - unsupported db_redis column type: </xsl:text>
		    <xsl:value-of select="$type"/>
		    <xsl:text>.</xsl:text>
		</xsl:message>
	    </xsl:otherwise>
	</xsl:choose>
	<xsl:if test="null[@db=$db] or null[not(@db)]">
	    <xsl:text>,null</xsl:text>
	</xsl:if>
	<xsl:if test="autoincrement">
	    <xsl:text>,auto</xsl:text>
	</xsl:if>
	<xsl:if test="$sign=0 and ($type='char' or $type='short' or $type='int'
		or $type='long' or $type='bigint')">
	    <xsl:text>,unsigned</xsl:text>
	</xsl:if>
    </xsl:template>

    <!-- "__index": the first column of every <index> of the table and the
	 $redis.index ones; never the primary key, a blob or a double -->
    <xsl:template match="column" mode="index">
	<xsl:param name="table.name"/>
	<xsl:variable name="type">
	    <xsl:call-template name="get-type"/>
	</xsl:variable>
	<xsl:variable name="name">
	    <xsl:call-template name="redis-name"/>
	</xsl:variable>
	<xsl:if test="not(primary) and $type!='binary' and $type!='blob'
		and $type!='float' and $type!='double'
		and not(contains($redis.noindex, concat(' ', $table.name, ' ')))
		and ((@id and @id=../index/colref[1]/@linkend)
		or contains($redis.index, concat(' ', $table.name, ':', $name, ' ')))">
	    <xsl:value-of select="$name"/>
	    <xsl:text> </xsl:text>
	</xsl:if>
    </xsl:template>

    <!-- "__rindex": the $redis.rindex columns; whole numbers and datetime
	 only, never the primary key -->
    <xsl:template match="column" mode="rindex">
	<xsl:param name="table.name"/>
	<xsl:variable name="type">
	    <xsl:call-template name="get-type"/>
	</xsl:variable>
	<xsl:variable name="name">
	    <xsl:call-template name="redis-name"/>
	</xsl:variable>
	<xsl:if test="contains($redis.rindex, concat(' ', $table.name, ':', $name, ' '))">
	    <xsl:if test="primary or not($type='char' or $type='short' or $type='int'
		    or $type='long' or $type='bigint' or $type='datetime')">
		<xsl:message terminate="yes">
		    <xsl:text>ERROR: Table: </xsl:text>
		    <xsl:value-of select="$table.name"/>
		    <xsl:text>, column: </xsl:text>
		    <xsl:value-of select="$name"/>
		    <xsl:text> - a db_redis range index needs an int, bigint or datetime column that is not the primary key.</xsl:text>
		</xsl:message>
	    </xsl:if>
	    <xsl:value-of select="$name"/>
	    <xsl:text> </xsl:text>
	</xsl:if>
    </xsl:template>

    <!-- one "__default:<column>" field per non-NULL default, value quoted -->
    <xsl:template match="column" mode="default">
	<xsl:variable name="default"
		select="default[@db=$db] | default[not(@db)][not(../default[@db=$db])]"/>
	<xsl:variable name="type">
	    <xsl:call-template name="get-type"/>
	</xsl:variable>
	<xsl:variable name="value" select="string($default[1])"/>
	<xsl:if test="$default and not($default/null)">
	    <xsl:if test="count($default)!=1 or translate($value, '&#x09;&#x0A;&#x0D;', '')!=$value
		    or ($type!='string' and $type!='text' and $type!='binary' and $type!='blob'
			and $type!='datetime' and string(number($value))='NaN')
		    or (($type='char' or $type='short' or $type='int' or $type='long'
			or $type='bigint') and translate($value, '0123456789', '')!=''
			and (not(starts-with($value, '-'))
			or translate(substring($value, 2), '0123456789', '')!=''))">
		<xsl:message terminate="yes">
		    <xsl:text>ERROR: Table: </xsl:text>
		    <xsl:value-of select="normalize-space(parent::table/name)"/>
		    <xsl:text>, column: </xsl:text>
		    <xsl:value-of select="normalize-space(name)"/>
		    <xsl:text> - db_redis cannot use the default '</xsl:text>
		    <xsl:value-of select="$value"/>
		    <xsl:text>'.</xsl:text>
		</xsl:message>
	    </xsl:if>
	    <xsl:text> __default:</xsl:text>
	    <xsl:call-template name="redis-name"/>
	    <xsl:text> "</xsl:text>
	    <xsl:call-template name="escape">
		<xsl:with-param name="s">
		    <xsl:call-template name="escape">
			<xsl:with-param name="s" select="$value"/>
			<xsl:with-param name="c" select="'\'"/>
		    </xsl:call-template>
		</xsl:with-param>
		<xsl:with-param name="c" select="'&quot;'"/>
	    </xsl:call-template>
	    <xsl:text>"</xsl:text>
	</xsl:if>
    </xsl:template>

    <!-- put a backslash before every $c of $s (redis-cli double quotes) -->
    <xsl:template name="escape">
	<xsl:param name="s"/>
	<xsl:param name="c"/>
	<xsl:choose>
	    <xsl:when test="contains($s, $c)">
		<xsl:value-of select="concat(substring-before($s, $c), '\', $c)"/>
		<xsl:call-template name="escape">
		    <xsl:with-param name="s" select="substring-after($s, $c)"/>
		    <xsl:with-param name="c" select="$c"/>
		</xsl:call-template>
	    </xsl:when>
	    <xsl:otherwise>
		<xsl:value-of select="$s"/>
	    </xsl:otherwise>
	</xsl:choose>
    </xsl:template>

</xsl:stylesheet>
